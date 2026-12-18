"""Deterministic regressions for the review findings."""

import dataclasses
import importlib.util
import os
import stat
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from recursion_core.vfs import capture, escalate, guard, ops, overlay, publish
from recursion_core.vfs.tests.support import TreeCase, read, write
from recursion_core.vfs.tests.test_vfs import mount_of, plan_for


class ReviewTests(TreeCase):
    def plan(self, initial=None, changes=None):
        self.make(initial or {"a": b"old"})
        mount = overlay.Mount(capture.capture_tree(self.root))
        mount.main.commit(changes or {"/a": b"new"}, 0)
        return publish.prepare_publish(mount, mount.main, self.root)

    def test_empty_repetition_compiles_in_linear_work(self):
        matcher = ops.compile_pattern("((((){255}){255}){255}){255}")
        self.assertTrue(matcher.line_matches(b"anything"))
        self.assertLessEqual(matcher.compile_steps, 2)
        with mock.patch.object(ops, "_simplify", side_effect=lambda node: node):
            with self.assertRaises(overlay.VfsError) as caught:
                ops.compile_pattern("((((){255}){255}){255}){255}")
        self.assertEqual(caught.exception.code, "pattern_too_complex")

    def test_token_refuses_replaced_plan_and_false_blob_hash(self):
        plan = self.plan()
        blob = next(iter(plan.blobs.values()))
        forged = capture.BlobRef(blob.sha256, 4, b"evil")
        variants = [
            dataclasses.replace(plan, blobs=MappingProxyType({blob.sha256: forged})),
            dataclasses.replace(plan, changes=()),
            dataclasses.replace(plan, summary="changed"),
            dataclasses.replace(plan, approval_lines=()),
            dataclasses.replace(plan),
        ]
        for variant in variants:
            token = publish.issue_approval(plan, approved=True)
            with self.assertRaises(publish.ApprovalRefused):
                publish.materialize(variant, token)
            self.assertEqual(read(self.root, "a"), b"old")
        bad = variants[0]
        token = publish.issue_approval(bad, approved=True)
        with self.assertRaises(publish.ApprovalRefused):
            publish.materialize(bad, token)
        self.assertEqual(read(self.root, "a"), b"old")

    def test_approval_detects_mutable_mapping_backing_changes(self):
        plan = self.plan()
        backing = dict(plan.blobs)
        plan = dataclasses.replace(plan, blobs=MappingProxyType(backing))
        token = publish.issue_approval(plan, approved=True)
        backing.clear()
        with self.assertRaises(publish.ApprovalRefused):
            publish.materialize(plan, token)
        self.assertEqual(read(self.root, "a"), b"old")

    def test_capture_open_size_drift_and_growth(self):
        self.make({"a": b"x"})
        real_open = os.open
        raced = []

        def open_then_grow(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if os.path.basename(path) == "a" and not raced:
                raced.append(True)
                write(self.root, "a", b"too large")
            return fd

        with mock.patch.object(capture.os, "open", open_then_grow):
            with self.assertRaises(capture.CaptureRefused):
                capture.capture_tree(self.root, by_fd=False, max_total_bytes=1)
        self.assertTrue(raced)
        budget = capture._Budget(2, 100, 1)
        budget.admit("/a", 1)
        with mock.patch.object(capture.os, "read", side_effect=[b"xx", b""]):
            with self.assertRaises(capture.CaptureRefused):
                capture._read_fd(1, "/a", 1, budget)
        with self.assertRaises(capture.CaptureRefused):
            capture.capture_tree(self.root, max_total_bytes=1)

    def test_capture_case_conflicts_include_empty_directories(self):
        self.make({"a/file": b"x"})
        os.mkdir(os.path.join(self.root, "empty"))
        real_listdir, real_lstat = os.listdir, os.lstat

        def listing(path):
            if path == self.root:
                return ["A", "a"]
            return real_listdir(path)

        def info(path):
            if path == os.path.join(self.root, "A"):
                return real_lstat(os.path.join(self.root, "empty"))
            return real_lstat(path)

        # A synthetic case-sensitive listing exercises the same traversal on Windows.
        with mock.patch.object(capture.os, "listdir", listing), mock.patch.object(capture.os, "lstat", info):
            with mock.patch.object(guard.PathGuard, "pin"):
                with self.assertRaises(capture.CaptureRefused) as caught:
                    capture.capture_tree(self.root, by_fd=False)
        self.assertEqual(caught.exception.code, "case_conflict")
        os.unlink(os.path.join(self.root, "a", "file"))
        with mock.patch.object(capture.os, "listdir", listing), mock.patch.object(capture.os, "lstat", info):
            with mock.patch.object(guard.PathGuard, "pin"):
                with self.assertRaises(capture.CaptureRefused) as caught:
                    capture.capture_tree(self.root, by_fd=False)
        self.assertEqual(caught.exception.code, "case_conflict")

    def test_adapter_defensively_freezes_permissions(self):
        mount = mount_of({"/allowed/a": b"x"})
        record = escalate.build_record(mount.main, plan_for("cat", executable="wasm"),
                                       grants=["cat", "apply_patch"], expected_writes=["/allowed/a"],
                                       ro_mounts={"/allowed": mount.base.tree_digest})
        contract = escalate.WasmAdapterContract(record)
        record["grants"].append("ls")
        record["expected_writes"].append("/elsewhere")
        record["ro_mount_hashes"]["/"] = mount.base.tree_digest
        for verb, path in (("cat", "/elsewhere"), ("apply_patch", "/elsewhere"), ("ls", "/allowed")):
            with self.assertRaises(escalate.RecordRefused):
                contract.check(verb, path)
        self.assertIsInstance(contract.record["expected_writes"], frozenset)
        with self.assertRaises(TypeError):
            contract.record["ro_mount_hashes"]["/"] = mount.base.tree_digest

    def test_import_validates_digest_and_forks_exact_snapshot(self):
        mount = mount_of({"/a": b"base"})
        parent, other = mount.fork(mount.main), mount.fork(mount.main)
        parent.commit({"/a": b"one"}, 0)
        other.commit({"/a": b"two"}, 0)
        record = escalate.build_record(parent, plan_for("cat", executable="wasm"),
                                       grants=["apply_patch"], expected_writes=["/result"])
        with self.assertRaises(escalate.RecordRefused):
            escalate.import_result(mount, other, {"/result": b"out"}, record=record)
        real_fork = mount.fork_head

        def race(branch, head):
            branch.commit({"/a": b"later"}, branch.generation)
            return real_fork(branch, head)

        with mock.patch.object(mount, "fork_head", race):
            child = escalate.import_result(mount, parent, {"/result": b"out"}, record=record)
        self.assertEqual(ops.cat(child, "/a"), b"one")
        self.assertEqual(ops.cat(parent, "/a"), b"later")

    def test_publish_refuses_both_directory_transitions_before_approval(self):
        for index, (base, removed, added) in enumerate((
                ({"a/b": b"x"}, "/a/b", "/a"), ({"a": b"x"}, "/a", "/a/b"))):
            root = self.sub("case%d" % index)
            self.make(base, root)
            mount = overlay.Mount(capture.capture_tree(root))
            mount.main.commit({removed: None}, 0)
            mount.main.commit({added: b"y"}, 1)
            with self.assertRaises(publish.PublishRefused) as caught:
                publish.prepare_publish(mount, mount.main, root)
            self.assertEqual(caught.exception.code, "directory_transition")
            self.assertEqual(mount.tokens, {})

    def test_single_file_search_budget(self):
        mount = mount_of({"/a": b"x"})
        with self.assertRaises(overlay.VfsError) as caught:
            ops.search(mount.main, "x", prefix="/a", max_files=0)
        self.assertEqual(caught.exception.code, "file_budget")

    def test_classifier_grammar_regressions(self):
        path = Path(__file__).resolve().parents[4] / "tools" / "check_c_w3_1_vfs.py"
        spec = importlib.util.spec_from_file_location("check_vfs", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module._self_check(), 20)

    @unittest.skipUnless(guard._win_handle_supported(), "Windows handle tests")
    def test_windows_ancestor_handles_prevent_replacement(self):
        self.make({"dir/a": b"x"})
        directory = os.path.join(self.root, "dir")
        with guard.PathGuard(self.root) as held:
            held.pin(directory)
            with self.assertRaises(OSError):
                os.rename(directory, directory + "-moved")
            with self.assertRaises(OSError):
                os.rename(self.root, self.root + "-moved")
            fd = os.open(os.path.join(directory, "a"), os.O_RDONLY)
            try:
                held.verify_fd(fd)
                real_final = guard._final
                root_handle = held.handles[self.root]

                def escaped(api, handle):
                    if handle != root_handle:
                        return held.prefix + "-outside\\a"
                    return real_final(api, handle)

                with mock.patch.object(guard, "_final", escaped):
                    with self.assertRaises(OSError):
                        held.verify_fd(fd)
            finally:
                os.close(fd)

    @unittest.skipUnless(guard._win_handle_supported(), "Windows handle tests")
    def test_windows_capture_and_publish_refuse_final_handle_escape(self):
        plan = self.plan()
        real_final = guard._final

        def escaped(api, handle):
            final = real_final(api, handle)
            if final.endswith("\\a") or ".tmp" in final:
                return guard._normalized(self.root) + "-outside\\a"
            return final

        with mock.patch.object(guard, "_final", escaped):
            with self.assertRaises(capture.CaptureRefused):
                capture.capture_tree(self.root)
            with self.assertRaises(publish.PublishRefused):
                publish._publish_by_path(plan, "escape")
        self.assertEqual(read(self.root, "a"), b"old")
        self.assertFalse(any(name.startswith(publish.STAGE_PREFIX) for name in os.listdir(self.root)))


class DescriptorBridge:
    """Exercise the POSIX transaction on real files, adapting dir_fd on Windows."""

    def __init__(self):
        self.saved = {name: getattr(os, name, None) for name in
                      ("open", "close", "fstat", "stat", "mkdir", "rmdir", "listdir", "unlink", "rename",
                       "link", "chmod", "fchmod", "fsync")}
        self.dirs = {}
        self.files = {}
        self.modes = {}
        self.next_fd = -100
        self.stack = ExitStack()

    def path(self, path, fd=None):
        return os.path.join(self.dirs[fd], path) if fd is not None else path

    def __enter__(self):
        for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"):
            self.stack.enter_context(mock.patch.object(os, flag, getattr(os, flag, 0), create=True))
        for name in self.saved:
            self.stack.enter_context(mock.patch.object(os, name, getattr(self, name), create=True))
        return self

    def __exit__(self, *args):
        self.stack.close()

    def open(self, path, flags, mode=0o777, *, dir_fd=None):
        path = self.path(path, dir_fd)
        if stat.S_ISDIR(self.saved["stat"](path).st_mode) if os.path.exists(path) else False:
            self.next_fd -= 1
            self.dirs[self.next_fd] = path
            return self.next_fd
        fd = self.saved["open"](path, flags, mode)
        self.files[fd] = path
        return fd

    def close(self, fd):
        if fd in self.dirs:
            del self.dirs[fd]
        else:
            self.files.pop(fd, None)
            self.saved["close"](fd)

    def fstat(self, fd):
        if fd in self.dirs:
            return self.saved["stat"](self.dirs[fd])
        info = self.saved["fstat"](fd)
        path = self.files[fd]
        if path not in self.modes:
            return info
        return SimpleNamespace(st_mode=stat.S_IFREG | self.modes[path], st_nlink=info.st_nlink,
                               st_dev=info.st_dev, st_ino=info.st_ino)

    def stat(self, path, *, dir_fd=None, follow_symlinks=True):
        return self.saved["stat"](self.path(path, dir_fd), follow_symlinks=follow_symlinks)

    def mkdir(self, path, mode=0o777, *, dir_fd=None):
        return self.saved["mkdir"](self.path(path, dir_fd), mode)

    def rmdir(self, path, *, dir_fd=None):
        return self.saved["rmdir"](self.path(path, dir_fd))

    def listdir(self, path):
        return self.saved["listdir"](self.dirs[path] if isinstance(path, int) else path)

    def unlink(self, path, *, dir_fd=None):
        return self.saved["unlink"](self.path(path, dir_fd))

    def rename(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        return self.saved["rename"](self.path(src, src_dir_fd), self.path(dst, dst_dir_fd))

    def link(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
        return self.saved["link"](self.path(src, src_dir_fd), self.path(dst, dst_dir_fd))

    def chmod(self, path, mode, *, dir_fd=None):
        path = self.path(path, dir_fd)
        self.modes[path] = mode
        return self.saved["chmod"](path, mode)

    def fchmod(self, fd, mode):
        path = self.dirs.get(fd, self.files.get(fd))
        self.modes[path] = mode
        return self.saved["chmod"](path, mode)

    def fsync(self, fd):
        if fd not in self.dirs:
            return self.saved["fsync"](fd)


class TransactionTests(TreeCase):
    plan = ReviewTests.plan

    def test_incomplete_rollback_preserves_displaced_original(self):
        plan = self.plan()
        with DescriptorBridge() as bridge:
            real_link = bridge.link

            def refuse_landing(src, dst, **kwargs):
                if src.startswith("f"):
                    raise OSError("injected landing failure")
                return real_link(src, dst, **kwargs)

            with mock.patch.object(publish, "_rename2_fn", return_value=None):
                with mock.patch.object(os, "link", refuse_landing):
                    with mock.patch.object(publish, "_roll_back", return_value=["injected rollback failure"]):
                        with self.assertRaises(publish.PublishRefused) as caught:
                            publish._publish_by_fd(plan, "recovery")
        self.assertEqual(caught.exception.code, "rollback_incomplete")
        recovery = os.path.join(self.root, publish.STAGE_PREFIX + "recovery")
        self.assertIn("recovery=" + recovery, caught.exception.detail)
        self.assertEqual(read(recovery, "b0"), b"old")

    def test_displaced_concurrent_content_is_restored(self):
        plan = self.plan()
        with DescriptorBridge() as bridge:
            real_rename = bridge.rename

            def race(src, dst, **kwargs):
                if src == "a" and dst == "b0":
                    write(self.root, "a", b"concurrent")
                return real_rename(src, dst, **kwargs)

            with mock.patch.object(publish, "_rename2_fn", return_value=None):
                with mock.patch.object(os, "rename", race):
                    with self.assertRaises(publish.PublishRefused) as caught:
                        publish._publish_by_fd(plan, "race")
        self.assertEqual(caught.exception.code, "rolled_back")
        self.assertEqual(read(self.root, "a"), b"concurrent")

    def test_add_does_not_clobber_concurrent_file(self):
        plan = self.plan(changes={"/new": b"approved"})
        with DescriptorBridge() as bridge:
            real_link = bridge.link

            def race(src, dst, **kwargs):
                if dst == "new":
                    write(self.root, "new", b"concurrent")
                return real_link(src, dst, **kwargs)

            with mock.patch.object(publish, "_rename2_fn", return_value=None):
                with mock.patch.object(os, "link", race):
                    with self.assertRaises(publish.PublishRefused):
                        publish._publish_by_fd(plan, "add")
        self.assertEqual(read(self.root, "new"), b"concurrent")

    def test_fallback_rollback_restores_executable_mode(self):
        plan = self.plan(initial={"a": b"old", "z": b"last"}, changes={"/a": b"new", "/z": b"new last"})
        with DescriptorBridge() as bridge:
            bridge.chmod(os.path.join(self.root, "a"), 0o755)
            real_rename = bridge.rename

            def fail_second(src, dst, **kwargs):
                if src == "z":
                    raise OSError("injected second change failure")
                return real_rename(src, dst, **kwargs)

            with mock.patch.object(publish, "_rename2_fn", return_value=None):
                with mock.patch.object(os, "rename", fail_second):
                    with self.assertRaises(publish.PublishRefused) as caught:
                        publish._publish_by_fd(plan, "mode")
            restored = os.path.join(self.root, publish.STAGE_PREFIX + "mode", "b0")
            self.assertEqual(bridge.modes[restored], 0o755)
        self.assertEqual(caught.exception.code, "rolled_back")
        self.assertEqual(read(self.root, "a"), b"old")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, "a")).st_mode), 0o755)

    @unittest.skipIf(os.name == "nt", "POSIX rollback and RLIMIT_NOFILE tests")
    def test_posix_rollback_preserves_replaced_addition_and_bounds_parent_fds(self):
        import errno
        import resource
        plan = self.plan(initial={"keep": b"k"}, changes={"/a": b"added-a", "/z": b"added-z"})
        real_rename2 = publish._rename2
        real_link = os.link

        def _replace_a_and_fail():
            tmp = os.path.join(self.root, ".user-tmp")
            with open(tmp, "wb") as handle:
                handle.write(b"concurrent-user")
            os.replace(tmp, os.path.join(self.root, "a"))
            raise OSError(errno.EIO, "injected failure on /z")

        def inject_rename2(fn, src_fd, src, dst_fd, dst, flags):
            if dst == "z":
                _replace_a_and_fail()
            return real_rename2(fn, src_fd, src, dst_fd, dst, flags)

        def inject_link(src, dst, **kwargs):
            if dst == "z":
                _replace_a_and_fail()
            return real_link(src, dst, **kwargs)

        with mock.patch.object(publish, "_rename2", side_effect=inject_rename2), \
                mock.patch.object(os, "link", side_effect=inject_link):
            with self.assertRaises(publish.PublishRefused) as caught:
                publish._publish_by_fd(plan, "repl")
        self.assertEqual(caught.exception.code, "rollback_incomplete")
        self.assertEqual(read(self.root, "a"), b"concurrent-user")

        many_root = self.sub("many-siblings")
        for i in range(90):
            write(many_root, f"d{i:03d}/f.txt", f"old-{i}".encode("ascii"))
        mount2 = overlay.Mount(capture.capture_tree(many_root))
        mount2.main.commit({f"/d{i:03d}/f.txt": f"new-{i}".encode("ascii") for i in range(90)}, 0)
        plan2 = publish.prepare_publish(mount2, mount2.main, many_root)
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        tight = min(soft, 64)
        resource.setrlimit(resource.RLIMIT_NOFILE, (tight, hard))
        try:
            publish.materialize(plan2, publish.issue_approval(plan2, approved=True))
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        self.assertEqual(read(many_root, "d089/f.txt"), b"new-89")

    @unittest.skipIf(os.name == "nt", "POSIX rollback modification tests")
    def test_posix_rollback_preserves_replaced_and_edited_modification(self):
        import errno
        for mode in ("replace", "in_place", "fifo"):
            with self.subTest(mode=mode):
                root = self.sub(f"mod-{mode}")
                write(root, "a", b"orig-a")
                write(root, "z", b"orig-z")
                mount = overlay.Mount(capture.capture_tree(root))
                mount.main.commit({"/a": b"new-a", "/z": b"new-z"}, 0)
                plan = publish.prepare_publish(mount, mount.main, root)
                real_rename2 = publish._rename2
                real_rename = os.rename

                def _mutate_a_and_fail():
                    target = os.path.join(root, "a")
                    if mode == "replace":
                        tmp = os.path.join(root, ".user-mod-tmp")
                        with open(tmp, "wb") as handle:
                            handle.write(b"concurrent-user-mod")
                        os.replace(tmp, target)
                    elif mode == "in_place":
                        with open(target, "wb") as handle:
                            handle.write(b"in-place-user-mod")
                    else:
                        os.unlink(target)
                        os.mkfifo(target)
                    raise OSError(errno.EIO, "injected failure on /z")

                def inject_rename2(fn, src_fd, src, dst_fd, dst, flags):
                    if dst == "z":
                        _mutate_a_and_fail()
                    return real_rename2(fn, src_fd, src, dst_fd, dst, flags)

                def inject_rename(src, dst, **kwargs):
                    if src == "z":
                        _mutate_a_and_fail()
                    return real_rename(src, dst, **kwargs)

                with mock.patch.object(publish, "_rename2", side_effect=inject_rename2), \
                        mock.patch.object(os, "rename", side_effect=inject_rename):
                    with self.assertRaises(publish.PublishRefused) as caught:
                        publish._publish_by_fd(plan, f"m-{mode}")
                self.assertEqual(caught.exception.code, "rollback_incomplete")
                if mode == "fifo":
                    self.assertTrue(stat.S_ISFIFO(os.lstat(os.path.join(root, "a")).st_mode))
                else:
                    expected = b"concurrent-user-mod" if mode == "replace" else b"in-place-user-mod"
                    self.assertEqual(read(root, "a"), expected)
                self.assertEqual(read(root, "z"), b"orig-z")
                stage_dir = os.path.join(root, f"{publish.STAGE_PREFIX}m-{mode}")
                self.assertTrue(os.path.isdir(stage_dir))
