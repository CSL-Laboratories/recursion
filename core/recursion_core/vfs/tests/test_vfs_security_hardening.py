"""Hardening regression tests for VFS core, publish transactions, and CoW backends."""

from __future__ import annotations

import csv
import ctypes
import errno
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.vfs import (
    capture,
    classify,
    cow_darwin as mac,
    cow_linux as linux,
    cow_substrate as cow,
    cow_win32 as win,
    escalate,
    guard,
    ops,
    overlay,
    publish,
)


def _mount(files):
    return overlay.Mount(capture.snapshot_from_files(files))


def _esc_plan(executable="wasm"):
    return {
        "verb": "run",
        "executable": executable,
        "native_code": False,
        "needs_gpu": False,
        "memory_mib": 64,
        "network": "none",
        "privileged": False,
        "escape": False,
        "scan_bytes": 0,
        "files": 0,
    }


class VfsPublishAndGuardHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "repo")
        os.mkdir(self.root)
        with open(os.path.join(self.root, "a.txt"), "wb") as fh:
            fh.write(b"old\n")

    def _plan(self, changes):
        mount = overlay.Mount(capture.capture_tree(self.root))
        if changes:
            mount.main.commit(changes, 0)
        return publish.prepare_publish(mount, mount.main, self.root)

    def test_posix_init_failure_closes_root_fd_without_unbound_local(self):
        plan = self._plan({"/a.txt": b"new\n"})
        closed = []
        for stage in ("open_root", "fstat", "mkdir", "fchmod"):
            closed.clear()
            with self.subTest(stage=stage):
                fake_open = mock.Mock(side_effect=OSError("root open") if stage == "open_root" else [10, 11])
                fake_fstat = mock.Mock(
                    side_effect=OSError("fstat fail") if stage == "fstat" else [
                        SimpleNamespace(st_dev=plan.mount.base.identity[0], st_ino=plan.mount.base.identity[1])
                    ]
                )
                fake_mkdir = mock.Mock(side_effect=OSError("mkdir fail") if stage == "mkdir" else None)
                fake_fchmod = mock.Mock(side_effect=OSError("fchmod fail") if stage == "fchmod" else None)
                with (
                    mock.patch.object(publish.os, "O_DIRECTORY", 0, create=True),
                    mock.patch.object(publish.os, "O_NOFOLLOW", 0, create=True),
                    mock.patch.object(publish.os, "O_NONBLOCK", 0, create=True),
                    mock.patch.object(publish.os, "open", fake_open),
                    mock.patch.object(publish.os, "fstat", fake_fstat),
                    mock.patch.object(publish.os, "mkdir", fake_mkdir),
                    mock.patch.object(publish.os, "fchmod", fake_fchmod, create=True),
                    mock.patch.object(publish.os, "listdir", return_value=[]),
                    mock.patch.object(publish.os, "rmdir"),
                    mock.patch.object(publish.os, "close", side_effect=closed.append),
                ):
                    with self.assertRaises(publish.PublishRefused) as caught:
                        publish._publish_by_fd(plan, "initfail")
                self.assertEqual(caught.exception.code, "rolled_back")
                if stage != "open_root":
                    self.assertIn(10, closed)

    def test_posix_new_dir_fchmod_failure_rolls_back_dir_and_closes_fd(self):
        plan = self._plan({"/sub/new.txt": b"hi\n"})
        open_fds = [100, 101, 102, 103]
        closed = []
        rmdirs = []
        made_sub = [False]

        def fake_open(*args, **kwargs):
            name = args[0]
            if name == "sub" and not made_sub[0]:
                raise FileNotFoundError(name)
            return open_fds.pop(0)

        def fake_mkdir(name, *args, **kwargs):
            if name == "sub":
                made_sub[0] = True

        def fake_fchmod(fd, mode):
            if fd == 103:
                raise OSError("fchmod child failed")

        root_st = SimpleNamespace(st_dev=plan.mount.base.identity[0], st_ino=plan.mount.base.identity[1],
                                  st_mode=stat.S_IFDIR | 0o700)
        file_st = SimpleNamespace(st_dev=1, st_ino=99, st_mode=stat.S_IFREG | 0o600, st_nlink=1)

        with (
            mock.patch.object(publish.os, "O_DIRECTORY", 0, create=True),
            mock.patch.object(publish.os, "O_NOFOLLOW", 0, create=True),
            mock.patch.object(publish.os, "O_NONBLOCK", 0, create=True),
            mock.patch.object(publish.os, "open", side_effect=fake_open),
            mock.patch.object(publish.os, "fstat", side_effect=lambda fd: root_st if fd in (100, 101) else file_st),
            mock.patch.object(publish.os, "stat", return_value=root_st),
            mock.patch.object(publish.os, "mkdir", side_effect=fake_mkdir),
            mock.patch.object(publish.os, "fchmod", side_effect=fake_fchmod, create=True),
            mock.patch.object(publish.os, "write", side_effect=lambda fd, mv: len(mv)),
            mock.patch.object(publish.os, "fsync"),
            mock.patch.object(publish.os, "listdir", return_value=[]),
            mock.patch.object(publish.os, "rmdir", side_effect=lambda p, **kw: rmdirs.append(p)),
            mock.patch.object(publish.os, "close", side_effect=closed.append),
        ):
            with self.assertRaises(publish.PublishRefused) as caught:
                publish._publish_by_fd(plan, "newdir")
        self.assertEqual(caught.exception.code, "rolled_back")
        self.assertIn(103, closed)
        self.assertIn("sub", rmdirs)

    def test_posix_post_commit_cleanup_failure_reports_cleanup_failed_without_rollback(self):
        plan = self._plan({"/a.txt": b"new\n"})
        root_st = SimpleNamespace(st_dev=plan.mount.base.identity[0], st_ino=plan.mount.base.identity[1],
                                  st_mode=stat.S_IFDIR | 0o700)
        old_sha_bytes = b"old\n"
        file_st = SimpleNamespace(st_dev=1, st_ino=50, st_mode=stat.S_IFREG | 0o600, st_nlink=1)
        staged_st = SimpleNamespace(st_dev=1, st_ino=51, st_mode=stat.S_IFREG | 0o600, st_nlink=1)
        fd_kinds = {}
        counter = [10]
        read_done = set()

        def fake_open(name, *args, **kwargs):
            fd = counter[0]
            counter[0] += 1
            if name == "f0" and len(args) > 1:
                fd_kinds[fd] = staged_st
            elif name in ("a.txt", "f0"):
                fd_kinds[fd] = file_st
            else:
                fd_kinds[fd] = root_st
            return fd

        def fake_read(fd, _n):
            if fd in read_done:
                return b""
            read_done.add(fd)
            return old_sha_bytes

        final_snap = SimpleNamespace(identity=plan.mount.base.identity, tree_digest=plan.target_digest)
        with (
            mock.patch.object(publish.os, "O_DIRECTORY", 0, create=True),
            mock.patch.object(publish.os, "O_NOFOLLOW", 0, create=True),
            mock.patch.object(publish.os, "O_NONBLOCK", 0, create=True),
            mock.patch.object(publish.os, "open", side_effect=fake_open),
            mock.patch.object(publish.os, "fstat", side_effect=lambda fd: fd_kinds[fd]),
            mock.patch.object(publish.os, "mkdir"),
            mock.patch.object(publish.os, "fchmod", create=True),
            mock.patch.object(publish.os, "chmod"),
            mock.patch.object(publish.os, "write", side_effect=lambda fd, mv: len(mv)),
            mock.patch.object(publish.os, "read", side_effect=fake_read),
            mock.patch.object(publish.os, "fsync"),
            mock.patch.object(publish.os, "close"),
            mock.patch.object(publish.os, "listdir", return_value=[]),
            mock.patch.object(publish.os, "rmdir", side_effect=OSError("stage busy")),
            mock.patch.object(publish, "_rename2", return_value=True),
            mock.patch.object(publish, "_roll_back") as rollback,
            mock.patch.object(publish, "capture_tree", return_value=final_snap),
        ):
            with self.assertRaises(publish.PublishRefused) as caught:
                publish._publish_by_fd(plan, "postcommit")
        self.assertEqual(caught.exception.code, "cleanup_failed")
        rollback.assert_not_called()

    def test_windows_excl_temp_collision_does_not_delete_existing_file(self):
        plan = self._plan({"/a.txt": b"new\n"})
        nonce = "existing1"
        existing_tmp = os.path.join(self.root, publish.STAGE_PREFIX + nonce + ".tmp")
        with open(existing_tmp, "wb") as fh:
            fh.write(b"keep-me")
        with self.assertRaises(publish.PublishRefused) as caught:
            publish._publish_by_path(plan, nonce)
        self.assertEqual(caught.exception.code, "rolled_back")
        self.assertTrue(os.path.exists(existing_tmp))
        with open(existing_tmp, "rb") as fh:
            self.assertEqual(fh.read(), b"keep-me")

    def test_windows_rollback_reports_incomplete_when_cleanup_fails(self):
        plan = self._plan({"/newdir/b.txt": b"hello\n"})
        with (
            mock.patch.object(publish.os, "write", side_effect=OSError("disk full")),
            mock.patch.object(publish.os, "rmdir", side_effect=PermissionError("locked")),
        ):
            with self.assertRaises(publish.PublishRefused) as caught:
                publish._publish_by_path(plan, "wrollback")
        self.assertEqual(caught.exception.code, "rollback_incomplete")

    def test_no_change_materialize_verifies_host(self):
        plan = self._plan({})
        token = publish.issue_approval(plan, approved=True)
        with mock.patch.object(publish, "capture_tree", side_effect=capture.CaptureRefused("changed", "dirty")):
            with self.assertRaises(publish.PublishRefused) as caught:
                publish.materialize(plan, token)
        self.assertEqual(caught.exception.code, "host_changed")

    def test_path_guard_close_handle_zero_raises_and_attempts_all_handles(self):
        held = guard.PathGuard(self.root, enabled=False)
        held.enabled = True
        held.handles = {"a": 1, "b": 2}
        held.paths = {"a": "pa", "b": "pb"}
        closed = []
        fake_api = SimpleNamespace(CloseHandle=lambda h: (closed.append(h), 0)[1])
        with mock.patch.object(guard, "_api", return_value=fake_api):
            with self.assertRaises(OSError):
                held.__exit__(None, None, None)
        self.assertEqual(closed, [2, 1])
        self.assertEqual(held.handles, {})

    def test_path_guard_close_failure_after_publish_reports_cleanup_failed(self):
        plan = self._plan({"/a.txt": b"new\n"})
        held = guard.PathGuard(self.root, enabled=False)
        held.enabled = True
        held.handles[self.root] = 7
        close = mock.Mock(return_value=0)
        with (
            mock.patch.object(publish, "PathGuard", return_value=held),
            mock.patch.object(held, "verify"),
            mock.patch.object(held, "verify_fd"),
            mock.patch.object(guard, "_api", return_value=SimpleNamespace(CloseHandle=close)),
            self.assertRaises(publish.PublishRefused) as caught,
        ):
            publish._publish_by_path(plan, "postcommit")
        close.assert_called_once_with(7)
        self.assertEqual(caught.exception.code, "cleanup_failed")
        self.assertEqual((Path(self.root) / "a.txt").read_bytes(), b"new\n")

    def test_path_guard_failure_before_publish_reports_host_changed(self):
        plan = self._plan({"/a.txt": b"new\n"})
        with mock.patch.object(publish.PathGuard, "__enter__", side_effect=OSError("cannot pin")):
            with self.assertRaises(publish.PublishRefused) as caught:
                publish._publish_by_path(plan, "precommit")
        self.assertEqual(caught.exception.code, "host_changed")
        self.assertEqual((Path(self.root) / "a.txt").read_bytes(), b"old\n")


class PathGuardCleanupTests(unittest.TestCase):
    def setUp(self):
        self.held = guard.PathGuard("root", enabled=False)
        self.held.enabled = True
        self.held.handles["root"] = 7
        self.held.paths["root"] = "resolved"
        self.close = mock.Mock(return_value=0)
        self.enterContext(mock.patch.object(guard, "_api", return_value=SimpleNamespace(CloseHandle=self.close)))

    def test_failed_unpin_does_not_retry_handle_on_exit(self):
        self.held.handles["child"] = 8
        self.held.paths["child"] = "resolved-child"
        self.close.side_effect = lambda handle: handle == 7
        with self.held:
            with self.assertRaises(OSError):
                self.held.unpin("child")
            self.assertNotIn("child", self.held.handles)
            self.assertNotIn("child", self.held.paths)
        self.assertEqual(self.close.call_args_list, [mock.call(8), mock.call(7)])

    def test_close_failure_preserves_rollback_incomplete_and_recovery_path(self):
        plan = SimpleNamespace(root=self.held.root)
        backup = os.path.join(plan.root, publish.STAGE_PREFIX + "rollback.bak")
        refusal = publish.PublishRefused("rollback_incomplete", "recovery=" + backup)
        with (
            mock.patch.object(publish, "PathGuard", return_value=self.held),
            mock.patch.object(publish, "_publish_path_guarded", side_effect=refusal),
            self.assertRaises(publish.PublishRefused) as caught,
        ):
            publish._publish_by_path(plan, "rollback")
        self.close.assert_called_once_with(7)
        self.assertIs(caught.exception, refusal)
        self.assertEqual(caught.exception.code, "rollback_incomplete")
        self.assertEqual(caught.exception.detail, "recovery=" + backup)
        self.assertIn("CloseHandle", caught.exception.__notes__[0])

    def test_close_failure_on_enter_preserves_pin_error(self):
        with mock.patch.object(self.held, "pin", side_effect=OSError("pin failed")):
            with self.assertRaisesRegex(OSError, "pin failed") as caught:
                self.held.__enter__()
        self.close.assert_called_once_with(7)
        self.assertIn("CloseHandle", caught.exception.__notes__[0])

    def test_close_none_callback_succeeds_while_zero_raises(self):
        self.close.return_value = None
        with self.held:
            pass
        self.close.assert_called_once_with(7)


class VfsCaptureOpsOverlayEscalateHardeningTests(unittest.TestCase):
    @unittest.skipUnless(capture._by_fd_supported(), "requires directory fd support")
    def test_wrapping_open_preserves_capture_by_fd_support(self):
        with mock.patch.object(capture.os, "open", wraps=os.open):
            self.assertTrue(capture._by_fd_supported())

    def test_capture_by_fd_validation_and_nul_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TypeError):
                capture.capture_tree(tmp, by_fd="false")
            with self.assertRaises(capture.CaptureRefused) as caught:
                capture.capture_tree(tmp + "\0bad")
            self.assertEqual(caught.exception.code, "not_directory")
            with mock.patch.object(capture, "_by_fd_supported", return_value=False):
                with self.assertRaises(capture.CaptureRefused) as caught:
                    capture.capture_tree(tmp, by_fd=True)
                self.assertEqual(caught.exception.code, "unreadable")

    def test_capture_by_fd_closes_all_stack_fds_on_close_error(self):
        closed = []
        dir_st = SimpleNamespace(st_dev=1, st_ino=10, st_mode=stat.S_IFDIR | 0o700)
        child_st = SimpleNamespace(st_dev=1, st_ino=11, st_mode=stat.S_IFDIR | 0o700)

        def fake_close(fd):
            closed.append(fd)
            if fd == 21:
                raise OSError("close child fail")

        with (
            mock.patch.object(capture.os, "O_DIRECTORY", 0, create=True),
            mock.patch.object(capture.os, "O_NOFOLLOW", 0, create=True),
            mock.patch.object(capture.os, "O_NONBLOCK", 0, create=True),
            mock.patch.object(capture.os, "lstat", return_value=dir_st),
            mock.patch.object(capture.os, "open", side_effect=[20, 21]),
            mock.patch.object(capture.os, "fstat", side_effect=[dir_st, child_st]),
            mock.patch.object(capture.os, "stat", side_effect=[child_st, OSError("boom")]),
            mock.patch.object(capture.os, "listdir", side_effect=[["sub"], ["x"]]),
            mock.patch.object(capture.os, "close", side_effect=fake_close),
        ):
            with self.assertRaises(OSError):
                capture._capture_by_fd("/fake", (), capture._Budget(10, 100, 100), capture.BlobTable())
        self.assertEqual(closed, [21, 20])

    @unittest.skipUnless(guard._win_handle_supported(), "Windows handle guard test")
    def test_windows_capture_holds_only_active_ancestor_handles(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(25):
                sub = os.path.join(tmp, f"d{i:02d}")
                os.mkdir(sub)
                with open(os.path.join(sub, "f.txt"), "wb") as fh:
                    fh.write(b"ok")
            max_held = 0
            orig_verify = guard.PathGuard.verify_fd

            def spy_verify(self_guard, fd):
                nonlocal max_held
                max_held = max(max_held, len(self_guard.handles))
                return orig_verify(self_guard, fd)

            with mock.patch.object(guard.PathGuard, "verify_fd", spy_verify):
                snap = capture.capture_tree(tmp, by_fd=False)
            self.assertEqual(len(snap.files), 25)
            self.assertLessEqual(max_held, 2)

    def test_shared_matcher_thread_safety_under_free_threading(self):
        matcher = ops.compile_pattern("(a|b)*a(a|b){13}")
        samples = [bytes(bits) + b"b" for bits in product(b"ab", repeat=13)]
        start = threading.Barrier(12)
        counts = threading.local()
        close = matcher._close

        # Each fresh DFA computes the beginning-of-line closure exactly once.
        def count_starts(seeds, bol, eol):
            if bol:
                counts.starts += 1
            return close(seeds, bol, eol)

        def worker(offset):
            counts.starts = 0
            start.wait(timeout=30)
            for i in range(len(samples)):
                line = samples[(i + offset) % len(samples)]
                expected = re.search(b"(a|b)*a(a|b){13}", line) is not None
                self.assertEqual(matcher.line_matches(line), expected, line)
            self.assertGreaterEqual(counts.starts, 2, "worker never reset its DFA")

        with mock.patch.object(matcher, "_close", count_starts), ThreadPoolExecutor(max_workers=12) as pool:
            futures = [pool.submit(worker, i * len(samples) // 12) for i in range(12)]
            for future in futures:
                future.result()

    def test_recursive_glob_matches_literal_file_prefix(self):
        branch = _mount({"/ab": b"x", "/a/b": b"y"}).main
        for pattern, name in (("/ab/**", "/ab"), ("/a/b/**", "/a/b"), ("/a/b/**/**", "/a/b")):
            with self.subTest(pattern=pattern):
                self.assertEqual(ops.glob(branch, pattern), (name,))
        self.assertEqual(ops.glob(branch, "/a/b/*"), ())
        self.assertEqual(ops.glob(branch, "/**"), ("/a/b", "/ab"))
        with mock.patch.object(ops, "GLOB_MAX_MATCHES", 0), self.assertRaises(overlay.VfsError) as caught:
            ops.glob(branch, "/ab/**")
        self.assertEqual(caught.exception.code, "too_many_matches")

    def test_ops_patch_surrogate_and_embedded_cr(self):
        with self.assertRaises(overlay.VfsError) as caught:
            ops.parse_patch("\ud800")
        self.assertEqual(caught.exception.code, "bad_patch")

        branch = _mount({"/f": b"a\rb\nc\n"}).main
        patch = b"--- a/f\n+++ b/f\n@@ -2 +2 @@\n-c\n+d\n"
        ops.apply_patch(branch, patch, expected_generation=0)
        self.assertEqual(ops.cat(branch, "/f"), b"a\rb\nd\n")

    def test_ops_quantifiers_escaped_ranges_dfa_caches_and_glob_pruning(self):
        for bad in ("a{1000}", "a{1,1000}", "a**", "a{2}{3}", "x{,5}", "x{,}", "{,}"):
            with self.subTest(bad=bad):
                with self.assertRaises(overlay.VfsError) as caught:
                    ops.compile_pattern(bad)
                self.assertEqual(caught.exception.code, "bad_pattern")

        m1 = ops.compile_pattern(r"[\--0]")
        self.assertTrue(m1.line_matches(b"."))
        self.assertTrue(m1.line_matches(b"-"))
        self.assertTrue(m1.line_matches(b"0"))
        self.assertFalse(m1.line_matches(b"1"))

        m2 = ops.compile_pattern(r"[\!-#]")
        self.assertTrue(m2.line_matches(b'"'))
        self.assertFalse(m2.line_matches(b"-"))

        with mock.patch.object(ops, "_DFA_MAX_STATES", 2):
            m3 = ops.compile_pattern("^a")
            resets = 0
            orig_init = ops._DfaCache.__init__

            def count_init(self_cache, matcher):
                nonlocal resets
                resets += 1
                return orig_init(self_cache, matcher)

            with mock.patch.object(ops._DfaCache, "__init__", count_init):
                self.assertFalse(m3.line_matches(b"xxxxx"))
            self.assertEqual(resets, 0)

        m4 = ops.compile_pattern("^a$")
        with mock.patch.object(m4, "_close", wraps=m4._close) as close_spy:
            for _ in range(50):
                self.assertTrue(m4.line_matches(b"a"))
        self.assertLessEqual(close_spy.call_count, 2)

        files = {"/a/hit": b"1", **{f"/b/f{i:03d}": b"0" for i in range(200)}}
        branch = _mount(files).main
        with mock.patch.object(ops, "_glob_matches", wraps=ops._glob_matches) as spy:
            self.assertEqual(ops.glob(branch, "/a/*"), ("/a/hit",))
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(ops.glob(branch, "/a/hit"), ("/a/hit",))
        self.assertEqual(ops.glob(branch, "/a/missing"), ())

    def test_overlay_branch_ids_huge_generation_and_case_rename_cache(self):
        mount = _mount({})
        child = mount.main.fork()
        for bad in (False, True, 1.0, [], -1, 10**5000):
            with self.subTest(bad=bad), self.assertRaises(overlay.VfsError) as caught:
                mount.branch(bad)
            self.assertEqual(caught.exception.code, "bad_branch")
        self.assertIs(mount.branch(child.id), child)

        with self.assertRaises(overlay.StaleGeneration):
            mount.main.commit({}, 10**5000)

        n = 64
        base = {f"/D/f{i:03d}": b"x" for i in range(n)}
        m2 = _mount(base)
        changes = {f"/D/f{i:03d}": None for i in range(n)}
        changes.update({f"/d/f{i:03d}": b"x" for i in range(n)})
        with mock.patch.object(overlay.View, "kind", wraps=overlay.View.kind, autospec=True) as spy:
            m2.main.commit(changes, 0)
        self.assertLessEqual(spy.call_count, n + 4)

    def test_classify_and_escalate_exact_types_and_builder_refusals(self):
        class S(str):
            pass

        plan = _esc_plan()
        self.assertTrue(classify.malformed({S(k): v for k, v in plan.items()}))
        row = next(csv.DictReader(["verb,files", "cat"]))
        parsed = classify.plan_from_row(row)
        self.assertEqual(classify.classify(parsed), (classify.REFUSE, "malformed"))

        mount = _mount({"/a": b"1"})
        rec = escalate.build_record(mount.main, plan, grants=["apply_patch"], expected_writes=["/a"])
        with self.assertRaises(escalate.RecordRefused) as caught:
            escalate.validate_record({S(k): v for k, v in rec.items()})
        self.assertEqual(caught.exception.code, "unknown_field")

        with self.assertRaises(escalate.RecordRefused) as caught:
            escalate.validate_record(dict(rec, generation=10**5000))
        self.assertEqual(caught.exception.code, "bad_generation")

        for kwargs, code in (
            ({"grants": ["cat", 1]}, "bad_grants"),
            ({"grants": ["apply_patch"], "expected_writes": [[]]}, "bad_writes"),
            ({"grants": ["cat"], "ro_mounts": ["bad"]}, "bad_mounts"),
        ):
            with self.subTest(code=code), self.assertRaises(escalate.RecordRefused) as caught:
                escalate.build_record(mount.main, plan, **kwargs)
            self.assertEqual(caught.exception.code, code)


class CowSubstrateHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.src = self.root / "src"
        self.src.mkdir()
        (self.src / "file").write_bytes(b"data")

    def test_select_refuses_handle_released_during_verify_and_invalid_inputs(self):
        class RacingBackend:
            tier = cow.CowTier.LINUX_OVERLAY_USERXATTR

            def probe(self, src=None):
                return cow.ProbeResult(self.tier, True, "linux", "ext4", True)

            def provision(self, src, n_files):
                return cow.CowHandle(self.tier, src, self.src_ws, cow.Isolation.ADVERSARIAL, n_files)

            def verify(self, h):
                h.release()

            def release(self, h):
                pass

        b = RacingBackend()
        b.src_ws = self.root / "ws"
        with self.assertRaises(cow.CowRefused) as caught:
            cow.select(self.src, 1, cow.Isolation.ADVERSARIAL, backends=[b], platform_override="linux")
        self.assertEqual(caught.exception.code, "E_COW_BACKEND_UNAVAILABLE")

        with self.assertRaises(cow.CowRefused) as caught:
            cow.select(self.src, 1, "INVALID", backends=[b], platform_override="linux")
        self.assertEqual(caught.exception.code, "E_COW_ISOLATION_MISMATCH")

        b.provision = lambda src, n: 123
        with self.assertRaises(cow.CowRefused) as caught:
            cow.select(self.src, 1, cow.Isolation.ADVERSARIAL, backends=[b], platform_override="linux")
        self.assertEqual(caught.exception.code, "E_COW_BACKEND_UNAVAILABLE")

    def test_audit_sink_failure_releases_handle_and_does_not_reemit(self):
        events = []
        released = []

        class OkBackend:
            tier = cow.CowTier.LINUX_OVERLAY_USERXATTR

            def probe(self, src=None):
                return cow.ProbeResult(self.tier, True, "linux", "ext4", True)

            def provision(self, src, n_files):
                return cow.CowHandle(self.tier, src, self.ws, cow.Isolation.ADVERSARIAL, n_files)

            def verify(self, h):
                pass

            def release(self, h):
                released.append(h)

        b = OkBackend()
        b.ws = self.root / "ws2"

        def bad_sink(ev):
            events.append(ev)
            raise OSError("sink down")

        with self.assertRaises(cow.CowRefused) as caught:
            cow.select(self.src, 1, cow.Isolation.ADVERSARIAL, backends=[b],
                       platform_override="linux", audit_sink=bad_sink)
        self.assertEqual(caught.exception.code, "E_COW_BACKEND_UNAVAILABLE")
        self.assertEqual(len(events), 1)
        self.assertEqual(len(released), 1)

    def test_resolve_confined_refuses_child_beneath_regular_file(self):
        with self.assertRaises(cow.CowRefused) as caught:
            cow.resolve_confined(self.src, "file/child")
        self.assertEqual(caught.exception.code, "E_COW_ESCAPE")

    def test_sentinel_preserves_escape_when_unlink_fails(self):
        ws = self.root / "ws_sent"
        ws.mkdir()
        h = cow.CowHandle(cow.CowTier.DARWIN_CLONEFILE, self.src, ws, cow.Isolation.NON_ADVERSARIAL, 1)
        with (
            mock.patch.object(Path, "read_bytes", return_value=b"wrong"),
            mock.patch.object(Path, "unlink", side_effect=PermissionError("locked")),
        ):
            with self.assertRaises(cow.CowRefused) as caught:
                cow.verify_sentinel(h)
        self.assertEqual(caught.exception.code, "E_COW_ESCAPE")

    def test_open_confined_fd_no_double_close_and_eintr_retry(self):
        closed = []

        def fake_close(fd):
            closed.append(fd)
            if fd == 5:
                raise OSError(errno.EIO, "close err")

        with (
            mock.patch.object(cow, "resolve_confined", return_value=self.src / "file"),
            mock.patch.object(cow.os, "name", "posix"),
            mock.patch.object(cow.os, "O_NOFOLLOW", 1, create=True),
            mock.patch.object(cow.os, "O_DIRECTORY", 2, create=True),
            mock.patch.object(cow.sys, "platform", "linux"),
            mock.patch.object(cow.os, "uname", return_value=SimpleNamespace(machine="x86_64"), create=True),
            mock.patch.object(cow.os, "open", return_value=5),
            mock.patch.object(cow.os, "close", side_effect=fake_close),
            mock.patch.object(cow, "_openat2", side_effect=[InterruptedError(errno.EINTR, "sig"), 7]) as openat2,
        ):
            with self.assertRaises(cow.CowRefused):
                cow.open_confined_fd(self.src, "file")
        self.assertEqual(openat2.call_count, 2)
        self.assertEqual(closed, [5, 7])

    def test_refs_pool_close_retry_and_post_close_warm_and_exact_probe(self):
        dup = mock.Mock(side_effect=lambda s, d: d.touch())
        pool = win.WinDevDriveRefsPoolBackend(self.root, volume_inspector=lambda _: ("ReFS", 1), duplicate_fn=dup)
        pool.warm(self.src, 5001)
        pool.warm(self.src, 5001)
        self.assertEqual(pool.probe_for(self.src, 5001).warm_slots, 2)
        self.assertEqual(pool.probe_for(self.src, 5002).warm_slots, 0)

        calls = []
        fail_once = [True]

        def flaky_release(h):
            calls.append(h.workspace)
            if fail_once[0]:
                fail_once[0] = False
                raise PermissionError("busy")

        pool.release = flaky_release
        with self.assertRaises(PermissionError):
            pool.close()
        self.assertEqual(len(calls), 2)
        pool.close()
        self.assertEqual(len(calls), 3)
        with self.assertRaises(cow.CowRefused):
            pool.warm(self.src, 5001)

    def test_interrupted_pool_close_retries_failed_and_pending_slots_only(self):
        for pool in (win.WinDevDriveRefsPoolBackend(self.root), mac.DarwinTemplatePoolBackend()):
            with self.subTest(pool=type(pool).__name__):
                slots = [mock.Mock() for _ in range(4)]
                pool._slots[self.src, 5001].extend(slots)
                slots[1].release.side_effect = [PermissionError("busy"), None]
                slots[2].release.side_effect = [KeyboardInterrupt(), None]
                with self.assertRaises(KeyboardInterrupt):
                    pool.close()
                self.assertEqual(pool._failed, slots[1:])
                self.assertEqual([slot.release.call_count for slot in slots], [1, 1, 1, 0])
                pool.close()
                self.assertEqual(pool._failed, [])
                self.assertEqual([slot.release.call_count for slot in slots], [1, 2, 2, 1])

    def test_win32_missing_error_code_avoids_winerror_zero(self):
        dll = SimpleNamespace(GetVolumePathNameW=mock.Mock(return_value=0))
        with (
            mock.patch.object(win, "_kernel", return_value=(ctypes, dll)),
            mock.patch.object(ctypes, "get_last_error", return_value=0, create=True),
            mock.patch.object(ctypes, "WinError", return_value=OSError("zero"), create=True) as win_error,
            mock.patch.dict(sys.modules, {"msvcrt": SimpleNamespace()}),
        ):
            with self.assertRaises(OSError):
                win._volume(self.src)
            with self.assertRaises(OSError):
                win._duplicate(self.src / "file", self.root / "copy")
            win_error.assert_not_called()

    def test_wsl_guest_validation_and_darwin_macos_guests_and_unicode_errors(self):
        wsl = win.WinWsl2VhdxOverlayBackend(probe_runner=lambda _: "ext4")
        for bad in (r"\\wsl$\Distro\home\a" + "\0b", r"\\wsl$\Distro\home\a" + "\rb", r"\\wsl$\Distro\   \x"):
            with self.subTest(bad=bad):
                self.assertFalse(wsl.probe(Path(bad)).available)

        for bad_count in (True, 1.5, "1", None):
            with self.subTest(bad_count=bad_count), mock.patch.object(sys, "platform", "darwin"):
                vz = mac.DarwinVzLinuxPoolBackend(sys.executable, macos_guests=bad_count)
                self.assertFalse(vz.probe().available)

        decode_err = UnicodeDecodeError("utf-8", b"\x80", 0, 1, "bad")
        with mock.patch.object(subprocess, "run", side_effect=decode_err):
            with self.assertRaises(cow.CowRefused):
                linux._run(["helper"])
            with self.assertRaises(cow.CowRefused):
                mac._helper(["helper"])

    def test_cross_volume_beats_cold_refs_and_release_retry_tracks_stage(self):
        provider = win.WinDevDriveRefsPoolBackend(
            self.root, volume_inspector=lambda p: ("ReFS", 1) if p == self.src else ("NTFS", 1),
        )
        with self.assertRaises(cow.CowRefused) as caught:
            cow.select(self.src, 5001, cow.Isolation.ADVERSARIAL, backends=[provider],
                       platform_override="win32", fs_type_override="refs")
        self.assertEqual(caught.exception.code, "E_COW_CROSS_VOLUME")

        umounts = []
        backend = linux.LinuxOverlayUserxattrBackend(runner=lambda argv: umounts.append(argv))
        h = cow.CowHandle(cow.CowTier.LINUX_OVERLAY_USERXATTR, self.src, self.root / "m",
                          cow.Isolation.ADVERSARIAL, 1, meta={"root": self.root / "r", "unmounted": False},
                          _backend=backend)
        with mock.patch.object(linux.shutil, "rmtree", side_effect=[PermissionError("busy"), None]):
            with self.assertRaises(PermissionError):
                h.release()
            self.assertEqual(h.state, cow.CowState.REFUSED)
            self.assertFalse(h.released)
            h.release()
        self.assertTrue(h.released)
        self.assertEqual(h.state, cow.CowState.RELEASE)
        self.assertEqual(len(umounts), 1)

    def test_select_uses_probe_on_mock_backends_without_synthesizing_probe_for(self):
        backend = mock.Mock(tier=cow.CowTier.LINUX_BTRFS_SNAPSHOT)
        backend.probe.return_value = cow.ProbeResult(backend.tier, True, "linux", "btrfs", True)
        backend.provision.return_value = cow.CowHandle(backend.tier, self.src, self.root, cow.Isolation.ADVERSARIAL, 1)
        handle = cow.select(self.src, 1, cow.Isolation.ADVERSARIAL, backends=[backend], platform_override="linux")
        backend.probe.assert_called_once_with(self.src)
        backend.verify.assert_called_once_with(handle)
        handle.release()
        backend.release.assert_called_once_with(handle)


if __name__ == "__main__":
    unittest.main()
