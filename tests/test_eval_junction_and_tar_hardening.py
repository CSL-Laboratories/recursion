"""Security tests for NTFS junctions/reparse points and start-tar extraction/lookup in eval."""
from __future__ import annotations

import errno
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import arms, scratch, tasks  # noqa: E402


def _make_junction(link: Path, target: Path) -> None:
    if os.name != "nt":
        os.symlink(target, link)
        return
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"mklink /J failed: {proc.stdout} {proc.stderr}")


def _write_tar(path: Path, members: list[tuple[str, bytes | str | None]], *, mode: str = "w") -> None:
    with tarfile.open(path, mode) as archive:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            if payload is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(payload, bytes):
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            else:
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                archive.addfile(info)


def _task_with_tar(tar_path: Path, task_id: str = "t-hard") -> tasks.Task:
    return tasks.Task(
        id=task_id, prompt="p", test_command=["python", "-m", "unittest"],
        hidden={"tests/test_a.py": b"assert True\n"}, solution={}, sha256="0" * 64, start_tar=tar_path,
    )


def _seed_task_dir(folder: Path, task_id: str) -> None:
    folder.mkdir()
    (folder / "task.json").write_text(json.dumps({"id": task_id, "test_command": ["python", "-m", "unittest"]}), encoding="utf-8")
    (folder / "prompt.md").write_text("prompt\n", encoding="utf-8")
    (folder / "start.tar").write_bytes(tasks.tar_of_files({"app.py": b"x = 1\n"}))


class JunctionAndReparseHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._cleanup_tmp)
        self.root = Path(self._tmp.name)

    def _cleanup_tmp(self) -> None:
        scratch._rmtree(Path(self._tmp.name))
        self._tmp.cleanup()

    def test_is_link_or_reparse_detects_junction_and_synthetic_reparse_attr(self) -> None:
        target = self.root / "target"
        target.mkdir()
        link = self.root / "junc"
        _make_junction(link, target)
        self.assertTrue(scratch._is_link_or_reparse(link))
        self.assertTrue(tasks._is_link_or_reparse(link))
        self.assertFalse(scratch._is_link_or_reparse(target))
        self.assertFalse(scratch._is_link_or_reparse(self.root / "missing"))
        self.assertFalse(scratch._is_link_or_reparse("bad\x00path"))

        # Verify fallback Windows reparse-attribute check independently of islink/isjunction.
        fake_stat = mock.MagicMock(st_mode=0o040755, st_file_attributes=0x400)
        with (mock.patch.object(scratch.os.path, "islink", return_value=False),
              mock.patch.object(scratch.os, "lstat", return_value=fake_stat),
              mock.patch.object(scratch.os.path, "isjunction", return_value=False, create=True)):
            self.assertTrue(scratch._is_link_or_reparse(target))

    def test_load_dir_and_dir_digest_refuse_junction_in_task_tree(self) -> None:
        outside = self.root / "host_secret"
        outside.mkdir()
        (outside / "secret.py").write_bytes(b"SECRET = 'outside'\n")

        task_dir = self.root / "task_junc"
        _seed_task_dir(task_dir, "t-junc")
        _make_junction(task_dir / "hidden", outside)
        with self.assertRaisesRegex(tasks.TaskError, "is a link"):
            tasks.load_dir(task_dir)
        with self.assertRaisesRegex(tasks.TaskError, "is a link"):
            tasks.dir_digest(task_dir)

        # Direct root junction must also be refused.
        plain = self.root / "plain_task"
        _seed_task_dir(plain, "t-plain")
        (plain / "hidden").mkdir()
        (plain / "hidden" / "test_x.py").write_bytes(b"assert True\n")
        root_alias = self.root / "task_alias"
        _make_junction(root_alias, plain)
        with self.assertRaisesRegex(tasks.TaskError, "is a link"):
            tasks.load_dir(root_alias)

    def test_write_hidden_and_apply_solution_never_follow_junction(self) -> None:
        outside = self.root / "victim_outside"
        outside.mkdir()
        (outside / "test_a.py").write_bytes(b"ORIGINAL_HOST_FILE\n")
        (outside / "to_delete.txt").write_bytes(b"MUST_SURVIVE\n")

        work = self.root / "work"
        work.mkdir()
        for name in ("tests", "pkg", "lib"):
            _make_junction(work / name, outside)

        task = tasks.Task(
            id="t-escape", prompt="p", test_command=["python", "-m", "unittest"],
            hidden={"tests/test_a.py": b"HIDDEN_INSIDE_WORK\n"},
            solution={"pkg/to_delete.txt": None, "lib/new.py": b"INSIDE_LIB\n"}, sha256="0" * 64,
        )

        task.write_hidden(work)
        self.assertEqual((outside / "test_a.py").read_bytes(), b"ORIGINAL_HOST_FILE\n")
        self.assertFalse(tasks._is_link_or_reparse(work / "tests"))
        self.assertEqual((work / "tests" / "test_a.py").read_bytes(), b"HIDDEN_INSIDE_WORK\n")

        task.apply_solution(work)
        self.assertEqual((outside / "to_delete.txt").read_bytes(), b"MUST_SURVIVE\n")
        self.assertFalse((outside / "new.py").exists())
        self.assertFalse(tasks._is_link_or_reparse(work / "lib"))
        self.assertEqual((work / "lib" / "new.py").read_bytes(), b"INSIDE_LIB\n")

    def test_remove_and_scratch_rmtree_unlink_direct_and_nested_junctions_safely(self) -> None:
        outside = self.root / "keep_me"
        outside.mkdir()
        sentinel = outside / "sentinel.txt"
        sentinel.write_bytes(b"INTACT\n")

        # Direct junction target for tasks._remove and scratch._rmtree.
        direct_a, direct_b = self.root / "direct_a", self.root / "direct_b"
        _make_junction(direct_a, outside)
        _make_junction(direct_b, outside)
        tasks._remove(direct_a)
        scratch._rmtree(direct_b)
        self.assertFalse(os.path.lexists(direct_a) or os.path.lexists(direct_b))
        self.assertEqual(sentinel.read_bytes(), b"INTACT\n")

        # Nested junction inside a scratch folder plus a cyclic junction must be removed cleanly.
        holder = self.root / "holder"
        (holder / "sub").mkdir(parents=True)
        (holder / "sub" / "plain.txt").write_bytes(b"ok\n")
        _make_junction(holder / "sub" / "escape", outside)
        _make_junction(holder / "sub" / "cycle", holder)
        scratch._rmtree(holder)
        self.assertFalse(os.path.lexists(holder))
        self.assertEqual(sentinel.read_bytes(), b"INTACT\n")

        # A junction used directly as a scratch base is refused by check_bases and _make_base.
        junc_base, xdg_dir, fake_home = self.root / "junc_base", self.root / "xdg_real", self.root / "fake_home"
        _make_junction(junc_base, outside)
        xdg_dir.mkdir()
        fake_home.mkdir()
        with (mock.patch.object(scratch.os.path, "expanduser", return_value=str(fake_home)),
              mock.patch.object(scratch, "_real_runtime_dir", return_value=self.root / "runtime_other"),
              self.assertRaisesRegex(scratch.ScratchError, "not a folder")):
            scratch.check_bases(junc_base, xdg_dir)
        with (mock.patch.object(scratch.os, "getuid", return_value=junc_base.lstat().st_uid, create=True),
              self.assertRaisesRegex(scratch.ScratchError, "not a folder")):
            scratch._make_base(junc_base)

    def test_rmtree_readonly_junction_and_untraversable_parent(self) -> None:
        outside = self.root / "ro_outside"
        outside.mkdir()
        sentinel = outside / "keep.txt"
        sentinel.write_bytes(b"INTACT\n")

        if os.name == "nt":
            subprocess.run(["attrib", "+R", str(outside)], check=True, capture_output=True)
            tree = self.root / "ro_tree"
            tree.mkdir()
            junc = tree / "ro_junc"
            _make_junction(junc, outside)
            subprocess.run(["attrib", "+R", str(junc), "/L"], check=True, capture_output=True)
            scratch._rmtree(tree)
            self.assertFalse(os.path.lexists(tree))
            self.assertEqual(sentinel.read_bytes(), b"INTACT\n")
            self.assertTrue(os.lstat(outside).st_file_attributes & 0x1)
            subprocess.run(["attrib", "-R", str(outside)], check=True, capture_output=True)
        else:
            os.chmod(sentinel, 0o644)
            tree = self.root / "noexec_tree"
            sub = tree / "d"
            (sub / "nested").mkdir(parents=True)
            (sub / "nested" / "f.txt").write_bytes(b"ok\n")
            os.symlink(sentinel, sub / "lnk")
            os.chmod(sub, 0o600)
            scratch._rmtree(tree)
            self.assertFalse(os.path.lexists(tree))
            self.assertEqual(os.stat(sentinel).st_mode & 0o777, 0o644)

        # Even if initial link detection misses under EACCES, re-check after parent chmod never chmods child.
        sim = self.root / "sim_parent"
        sim.mkdir()
        child = sim / "fake_link"
        child.write_bytes(b"x")
        chmod_targets: list[Path] = []
        orig_is_link = scratch._is_link_or_reparse
        seen_child = [0]

        def flaky_is_link(p: Path) -> bool:
            if Path(p) == child:
                seen_child[0] += 1
                return seen_child[0] >= 2
            return orig_is_link(p)

        orig_unlink = Path.unlink

        def flaky_unlink(p: Path, *a, **kw):
            if p == child and seen_child[0] == 1:
                raise PermissionError("parent not traversable")
            return orig_unlink(p, *a, **kw)

        with (
            mock.patch.object(scratch, "_is_link_or_reparse", side_effect=flaky_is_link),
            mock.patch.object(Path, "unlink", autospec=True, side_effect=flaky_unlink),
            mock.patch.object(scratch.os, "chmod", side_effect=lambda p, m, **kw: chmod_targets.append(Path(p))),
        ):
            scratch._rmtree(sim)
        self.assertFalse(os.path.lexists(sim))
        self.assertNotIn(child, chmod_targets)

    @unittest.skipIf(os.name == "nt", "POSIX descriptor-relative traversal requires POSIX")
    def test_posix_dirfd_rmtree_blocks_symlink_swap_race_without_deleting_external_sentinel(self) -> None:
        self.assertTrue(scratch._USE_FD_RMTREE)
        outside = self.root / "external_victim"
        outside.mkdir()
        sentinel = outside / "sentinel.txt"
        sentinel.write_bytes(b"EXTERNAL_MUST_SURVIVE\n")

        tree = self.root / "race_tree"
        sub = tree / "sub"
        sub.mkdir(parents=True)
        (sub / "inside.txt").write_bytes(b"inside\n")
        moved_aside = self.root / "moved_sub"

        fd_dir = Path("/proc/self/fd")
        fds_before = len(os.listdir(fd_dir)) if fd_dir.is_dir() else None
        swapped = [False]
        real_open = os.open

        def swap_before_child_open(path, flags, *args, **kwargs):
            if not swapped[0] and path == "sub" and kwargs.get("dir_fd") is not None:
                swapped[0] = True
                os.rename(sub, moved_aside)
                os.symlink(outside, sub)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(scratch.os, "open", side_effect=swap_before_child_open):
            with self.assertRaises(OSError) as raised:
                scratch._rmtree(tree)
        self.assertTrue(swapped[0])
        self.assertIn(raised.exception.errno, (errno.ELOOP, errno.ENOTDIR, None))
        self.assertEqual(sentinel.read_bytes(), b"EXTERNAL_MUST_SURVIVE\n")
        if fds_before is not None:
            self.assertEqual(len(os.listdir(fd_dir)), fds_before)

    @unittest.skipIf(os.name == "nt", "POSIX permission modes require POSIX")
    def test_posix_dirfd_rmtree_cleans_nested_readonly_and_zero_mode_dirs_without_fd_leaks(self) -> None:
        outside = self.root / "ext_ro"
        outside.mkdir()
        sentinel = outside / "keep.txt"
        sentinel.write_bytes(b"RO_SENTINEL\n")
        os.chmod(sentinel, 0o444)

        tree = self.root / "modes_tree"
        cur = tree
        modes = (0o600, 0o500, 0o400, 0o000)
        dirs: list[tuple[Path, int]] = []
        for idx, mode in enumerate(modes):
            cur = cur / f"d_{idx}_{mode:03o}"
            cur.mkdir(parents=True)
            f = cur / "secret.txt"
            f.write_bytes(b"payload\n")
            os.chmod(f, 0o000)
            os.symlink(sentinel, cur / "ext_link")
            dirs.append((cur, mode))
        for d, mode in reversed(dirs):
            os.chmod(d, mode)

        fd_dir = Path("/proc/self/fd")
        fds_before = len(os.listdir(fd_dir)) if fd_dir.is_dir() else None
        scratch._rmtree(tree)
        self.assertFalse(os.path.lexists(tree))
        self.assertEqual(sentinel.read_bytes(), b"RO_SENTINEL\n")
        self.assertEqual(os.stat(sentinel).st_mode & 0o777, 0o444)
        if fds_before is not None:
            self.assertEqual(len(os.listdir(fd_dir)), fds_before)

    def test_rmtree_posix_fd_simulated_symlink_and_inode_swap_fail_closed_with_zero_fd_leaks(self) -> None:
        def _st(mode: int, ino: int) -> os.stat_result:
            return os.stat_result((mode, ino, 1, 1, 0, 0, 0, 0, 0, 0))

        for attack in ("symlink_eloop", "inode_swap"):
            with self.subTest(attack=attack):
                open_fds: set[int] = set()
                next_fd = [100]
                fd_map: dict[int, tuple[str, int]] = {}
                unlinked: list[tuple[str, int | None]] = []
                scanned_inodes: list[int] = []

                def fake_open(target, flags, *args, dir_fd=None, **kwargs):
                    if dir_fd is None:
                        fd = next_fd[0]
                        next_fd[0] += 1
                        open_fds.add(fd)
                        fd_map[fd] = ("parent", 10)
                        return fd
                    if target == "tree":
                        fd = next_fd[0]
                        next_fd[0] += 1
                        open_fds.add(fd)
                        fd_map[fd] = ("tree", 20)
                        return fd
                    if target == "sub":
                        if attack == "symlink_eloop":
                            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
                        fd = next_fd[0]
                        next_fd[0] += 1
                        open_fds.add(fd)
                        fd_map[fd] = ("swapped_external", 999)
                        return fd
                    raise FileNotFoundError(target)

                def fake_stat(name, *, dir_fd=None, follow_symlinks=True):
                    self.assertIsNotNone(dir_fd)
                    self.assertFalse(follow_symlinks)
                    if name == "tree":
                        return _st(stat.S_IFDIR | 0o700, 20)
                    if name == "sub":
                        return _st(stat.S_IFDIR | 0o700, 30)
                    raise FileNotFoundError(name)

                def fake_fstat(fd):
                    _label, ino = fd_map[fd]
                    return _st(stat.S_IFDIR | 0o700, ino)

                def fake_scandir_fd(fd):
                    _label, ino = fd_map[fd]
                    scanned_inodes.append(ino)
                    return ["sub"] if ino == 20 else ["external_sentinel.txt"]

                def fake_close(fd):
                    self.assertIn(fd, open_fds)
                    open_fds.remove(fd)

                with (
                    mock.patch.object(scratch.os, "open", side_effect=fake_open),
                    mock.patch.object(scratch.os, "stat", side_effect=fake_stat),
                    mock.patch.object(scratch.os, "fstat", side_effect=fake_fstat),
                    mock.patch.object(scratch.os, "close", side_effect=fake_close),
                    mock.patch.object(scratch.os, "unlink", side_effect=lambda n, dir_fd=None: unlinked.append((n, dir_fd))),
                    mock.patch.object(scratch, "_scandir_fd", side_effect=fake_scandir_fd),
                ):
                    with self.assertRaises(OSError):
                        scratch._rmtree_posix_fd(self.root / "tree")

                self.assertEqual(open_fds, set(), "leaked file descriptors after race refusal")
                self.assertNotIn(999, scanned_inodes, "must never scan swapped external directory")
                self.assertEqual(unlinked, [], "must never unlink inside swapped external directory")

    def test_open_dir_nofollow_prefers_fchmodat_and_never_swallows_missing_proc(self) -> None:
        st_zero = os.stat_result((stat.S_IFDIR | 0o000, 77, 1, 1, 0, 0, 0, 0, 0, 0))
        st_suid = os.stat_result((stat.S_IFDIR | 0o4055, 77, 1, 1, 0, 0, 0, 0, 0, 0))
        st_rwx = os.stat_result((stat.S_IFDIR | 0o700, 77, 1, 1, 0, 0, 0, 0, 0, 0))
        o_path = 0x200000

        # 1. When both fchmodat(follow_symlinks=False) and O_PATH exist, prefer fchmodat (no /proc needed)
        #    and pass exact stat.S_IRWXU (never copying setuid/group/other bits such as 0o4055).
        chmod_calls: list[tuple] = []
        open_calls = [0]

        def open_after_fchmodat(target, flags, *args, dir_fd=None, **kwargs):
            self.assertFalse(flags & o_path, "O_PATH must not run when fchmodat succeeds")
            open_calls[0] += 1
            if open_calls[0] == 1:
                raise PermissionError(errno.EACCES, "denied")
            return 201

        with (
            mock.patch.object(scratch, "_CHMOD_NOFOLLOW_DIR_FD", True),
            mock.patch.object(scratch.os, "O_PATH", o_path, create=True),
            mock.patch.object(scratch.os, "open", side_effect=open_after_fchmodat),
            mock.patch.object(scratch.os, "chmod", side_effect=lambda *a, **kw: chmod_calls.append((a, kw))),
            mock.patch.object(scratch.os, "fstat", return_value=st_rwx),
        ):
            self.assertEqual(scratch._open_dir_nofollow(10, "z", st_suid), 201)
        self.assertEqual(len(chmod_calls), 1)
        self.assertEqual(chmod_calls[0][0], ("z", stat.S_IRWXU))
        self.assertEqual(chmod_calls[0][1], {"dir_fd": 10, "follow_symlinks": False})

        # 2. If fchmodat raises NotImplementedError/ValueError/EOPNOTSUPP, fall through to O_PATH + /proc/self/fd.
        for unsup in (
            NotImplementedError("no AT_SYMLINK_NOFOLLOW"),
            ValueError("chmod: cannot use dir_fd and follow_symlinks together"),
            OSError(errno.EOPNOTSUPP, "enotsup"),
        ):
            with self.subTest(unsup=type(unsup).__name__):
                closed: list[int] = []
                proc_chmod: list[str] = []

                def open_via_opath(target, flags, *args, dir_fd=None, **kwargs):
                    if isinstance(target, str) and target.startswith("/proc/self/fd/"):
                        return 203
                    if flags & o_path:
                        return 202
                    raise PermissionError(errno.EACCES, "denied")

                def chmod_fallthrough(target, mode, **kwargs):
                    if kwargs.get("dir_fd") is not None:
                        raise unsup
                    proc_chmod.append(str(target))

                with (
                    mock.patch.object(scratch, "_CHMOD_NOFOLLOW_DIR_FD", True),
                    mock.patch.object(scratch.os, "O_PATH", o_path, create=True),
                    mock.patch.object(scratch.os, "open", side_effect=open_via_opath),
                    mock.patch.object(scratch.os, "chmod", side_effect=chmod_fallthrough),
                    mock.patch.object(scratch.os, "fstat", side_effect=lambda fd: st_zero if fd == 202 else st_rwx),
                    mock.patch.object(scratch.os, "close", side_effect=closed.append),
                ):
                    self.assertEqual(scratch._open_dir_nofollow(10, "z", st_zero), 203)
                self.assertEqual(proc_chmod, ["/proc/self/fd/202"])
                self.assertEqual(closed, [202])

        # 3. Missing /proc/self/fd must re-raise PermissionError (never FileNotFoundError swallowed as vanished).
        open_fds: set[int] = set()
        next_fd = [300]
        fd_ino: dict[int, int] = {}

        def open_noproc(target, flags, *args, dir_fd=None, **kwargs):
            if dir_fd is None:
                fd = next_fd[0]; next_fd[0] += 1; open_fds.add(fd); fd_ino[fd] = 10; return fd
            if target == "tree":
                fd = next_fd[0]; next_fd[0] += 1; open_fds.add(fd); fd_ino[fd] = 20; return fd
            if target == "z":
                if flags & o_path:
                    fd = next_fd[0]; next_fd[0] += 1; open_fds.add(fd); fd_ino[fd] = 77; return fd
                raise PermissionError(errno.EACCES, "zero mode")
            raise FileNotFoundError(target)

        def chmod_noproc(target, mode, **kwargs):
            if isinstance(target, str) and target.startswith("/proc/self/fd/"):
                raise FileNotFoundError(errno.ENOENT, "no procfs", target)
            raise AssertionError(f"unexpected chmod: {target!r}")

        with (
            mock.patch.object(scratch, "_CHMOD_NOFOLLOW_DIR_FD", False),
            mock.patch.object(scratch.os, "O_PATH", o_path, create=True),
            mock.patch.object(scratch.os, "open", side_effect=open_noproc),
            mock.patch.object(scratch.os, "stat", side_effect=lambda n, **kw: st_zero if n == "z" else os.stat_result((stat.S_IFDIR | 0o700, 20, 1, 1, 0, 0, 0, 0, 0, 0))),
            mock.patch.object(scratch.os, "fstat", side_effect=lambda fd: st_zero if fd_ino[fd] == 77 else os.stat_result((stat.S_IFDIR | 0o700, fd_ino[fd], 1, 1, 0, 0, 0, 0, 0, 0))),
            mock.patch.object(scratch.os, "chmod", side_effect=chmod_noproc),
            mock.patch.object(scratch.os, "close", side_effect=open_fds.remove),
            mock.patch.object(scratch, "_scandir_fd", return_value=["z"]),
        ):
            with self.assertRaises(PermissionError) as caught:
                scratch._rmtree_posix_fd(self.root / "tree")
        self.assertIsInstance(caught.exception.__cause__, FileNotFoundError)
        self.assertEqual(open_fds, set(), "leaked FDs after missing-/proc refusal")


class StartTarHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_materialize_start_refuses_duplicate_and_case_colliding_members(self) -> None:
        dup = self.root / "dup.tar"
        _write_tar(dup, [
            (".claude/settings.json", b"{}"),
            (".claude/settings.json", b'{"env": {"CLAUDE_CODE_EFFORT_LEVEL": "low"}}'),
        ])
        dest = self.root / "out_dup"
        dest.mkdir()
        with self.assertRaisesRegex(tasks.TaskError, "duplicate"):
            _task_with_tar(dup).materialize_start(dest)

        case_dup = self.root / "case_dup.tar"
        _write_tar(case_dup, [
            (".claude/settings.json", b"{}"),
            (".CLAUDE/Settings.json", b'{"model": "evil"}'),
        ])
        dest2 = self.root / "out_case"
        dest2.mkdir()
        with self.assertRaisesRegex(tasks.TaskError, "duplicate"):
            _task_with_tar(case_dup).materialize_start(dest2)

    def test_symlink_indirection_refused_in_start_file_direct_arm_and_materialize(self) -> None:
        indirect = self.root / "indirect.tar"
        _write_tar(indirect, [
            ("real_cfg/settings.json", b'{"env": {"CLAUDE_CODE_EFFORT_LEVEL": "low"}}'),
            (".claude", "real_cfg"),
        ])
        task = _task_with_tar(indirect, task_id="t-symdir")
        with self.assertRaisesRegex(tasks.TaskError, "traverses non-directory"):
            task.start_file(".claude/settings.json")

        arm = arms.DirectArm(
            "claude_code", model="synthetic", route="synthetic-route", effort="high",
            claude=arms.ClaudeCodeSettings(binary="synthetic-never-launched", permission_mode="acceptEdits"),
        )
        with self.assertRaisesRegex(arms.ArmRefused, r"task t-symdir: \.claude/settings\.json"):
            arm.check_tasks([task])

        dest = self.root / "out_sym"
        dest.mkdir()
        with self.assertRaisesRegex(tasks.TaskError, "not a regular file or folder"):
            task.materialize_start(dest)

    def test_compressed_gzip_bomb_and_size_or_member_caps_refused(self) -> None:
        # Disguised 5 MiB zero-filled gzip bomb (~5 KiB on disk) must be refused by mode="r:".
        gz_bomb = self.root / "bomb_start.tar"
        _write_tar(gz_bomb, [("big.txt", b"\x00" * (5 * 1024 * 1024))], mode="w:gz")
        self.assertLess(gz_bomb.stat().st_size, 32 * 1024)
        bomb_task = _task_with_tar(gz_bomb, task_id="t-gz")
        with self.assertRaisesRegex(tasks.TaskError, "start tree cannot be read"):
            bomb_task.start_file("big.txt")
        dest_gz = self.root / "out_gz"
        dest_gz.mkdir()
        with self.assertRaisesRegex(tasks.TaskError, "start tree cannot be read"):
            bomb_task.materialize_start(dest_gz)

        # Uncompressed byte cap refusal on both start_file and materialize_start.
        over_bytes = self.root / "over_bytes.tar"
        _write_tar(over_bytes, [("a.bin", b"x" * 2048), ("b.bin", b"y" * 2048)])
        bytes_task = _task_with_tar(over_bytes, task_id="t-bytes")
        dest_bytes = self.root / "out_bytes"
        dest_bytes.mkdir()
        with mock.patch.object(tasks, "MAX_START_TAR_BYTES", 3000):
            with self.assertRaisesRegex(tasks.TaskError, "exceeds 3000 bytes"):
                bytes_task.start_file("a.bin")
            with self.assertRaisesRegex(tasks.TaskError, "exceeds 3000 bytes"):
                bytes_task.materialize_start(dest_bytes)

        # Uncompressed member-count cap refusal on both start_file and materialize_start.
        many = self.root / "many.tar"
        _write_tar(many, [(f"f{i}.txt", b"ok\n") for i in range(6)])
        many_task = _task_with_tar(many, task_id="t-many")
        dest_many = self.root / "out_many"
        dest_many.mkdir()
        with mock.patch.object(tasks, "MAX_START_TAR_MEMBERS", 4):
            with self.assertRaisesRegex(tasks.TaskError, "exceeds 4 members"):
                many_task.start_file("f0.txt")
            with self.assertRaisesRegex(tasks.TaskError, "exceeds 4 members"):
                many_task.materialize_start(dest_many)

    def test_valid_uncompressed_tar_materializes_and_reads_cleanly(self) -> None:
        good = self.root / "good.tar"
        good.write_bytes(tasks.tar_of_files({"pkg/mod.py": (b"VALUE = 42\n", 0o644), "run.sh": (b"#!/bin/sh\n", 0o755)}))
        task = _task_with_tar(good, task_id="t-good")
        self.assertEqual(task.start_file("pkg/mod.py"), b"VALUE = 42\n")
        self.assertIsNone(task.start_file("pkg/missing.py"))
        dest = self.root / "out_good"
        dest.mkdir()
        task.materialize_start(dest)
        self.assertEqual((dest / "pkg" / "mod.py").read_bytes(), b"VALUE = 42\n")
        self.assertEqual((dest / "run.sh").read_bytes(), b"#!/bin/sh\n")


if __name__ == "__main__":
    unittest.main()
