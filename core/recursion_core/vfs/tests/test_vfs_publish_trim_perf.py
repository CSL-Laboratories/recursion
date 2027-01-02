"""Approval bytes, publish races and working space on sparse overlays."""

import hashlib
import os
import stat
import tempfile
import tracemalloc
from dataclasses import replace
from unittest.mock import patch

from recursion_core.vfs import capture, overlay, publish
from recursion_core.vfs.tests.support import TreeCase, tree_bytes, write


def measured(fn, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = fn(*args)
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class PlanTests(TreeCase):
    def test_fork_inherits_edits_but_omits_reversions_and_transient_files(self):
        original = {"/Gone": b"old", "/same": b"x", "/src/a": b"old"}
        target = {"/gone": b"new", "/same": b"x", "/src/a": b"new"}
        base = capture.snapshot_from_files(original, root=self.root)
        mount = overlay.Mount(base)
        mount.main.commit({"/Gone": None, "/gone": b"new", "/tmp": b"t", "/same": b"y"}, 0)
        mount.main.commit({"/tmp": None, "/same": b"x", "/src/a": b"new"}, 1)
        fork = mount.main.fork()
        mount.main.commit({"/later": b"later"}, 2)
        plan = publish.prepare_publish(mount, fork, self.root)
        old = hashlib.sha256(b"old").hexdigest()
        new = hashlib.sha256(b"new").hexdigest()
        shown = self.root.encode("ascii", "backslashreplace").decode("ascii")
        lines = (
            "lazy_vfs.publish.v1", f"root={shown}", "branch=1", "generation=0",
            f"base={base.tree_digest}", f"target={capture.snapshot_from_files(target).tree_digest}",
            "summary=add=1 modify=1 delete=1", f"change=delete /Gone {old} -",
            f"change=add /gone - {new}", f"change=modify /src/a {old} {new}",
        )
        self.assertEqual(plan.approval_lines, lines)
        self.assertEqual(plan.digest, hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest())
        self.assertEqual({key: blob.data for key, blob in plan.blobs.items()}, {new: b"new"})

    def test_transitions_take_precedence_over_earlier_excluded_names(self):
        for old, new in (("/z", "/z/a/b"), ("/z/a/b", "/z")):
            with self.subTest(old=old):
                base = capture.snapshot_from_files({old: b"old", "/z!": b"keep"}, root=self.root)
                mount = overlay.Mount(replace(base, exclude=(".git",)))
                mount.main.commit({old: None, new: b"x", "/.GIT/b": b"x", "/.GIT/a": b"x"}, 0)
                with self.assertRaises(publish.PublishRefused) as caught:
                    publish.prepare_publish(mount, mount.main, self.root)
                self.assertEqual(caught.exception.code, "directory_transition")
                mount.main.commit({new: None}, 1)
                with self.assertRaises(publish.PublishRefused) as caught:
                    publish.prepare_publish(mount, mount.main, self.root)
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("excluded_path", "/.GIT/a is beneath an excluded top-level name"))

    def test_single_change_does_not_copy_the_checkout_or_its_directory_index(self):
        files = {f"/src/p{i}/main": b"x" for i in range(4096)}
        dirs = frozenset({"/src"} | {f"/src/p{i}" for i in range(4096)})
        base = replace(capture.snapshot_from_files(files, root=self.root), dirs=dirs)
        mount = overlay.Mount(base)
        mount.main.commit({"/src/p1/new/file": b"new"}, 0)
        plan, peak = measured(publish.prepare_publish, mount, mount.main, self.root)
        self.assertEqual(plan.summary, "add=1 modify=0 delete=0")
        self.assertLess(peak, 128 * 1024)
        with (patch.object(publish, "capture_tree", return_value=base),
              patch.object(publish, "MAX_DIRS", len(dirs) + 1)):
            _, peak = measured(publish._verify_host, plan)
            self.assertLess(peak, 128 * 1024)
            with patch.object(publish, "MAX_DIRS", len(dirs)), self.assertRaises(publish.PublishRefused) as caught:
                publish._verify_host(plan)
            self.assertEqual(caught.exception.code, "too_many_dirs")


class PublishTests(TreeCase):
    def test_spelling_check_does_not_build_a_second_directory_listing(self):
        listing = [f"Folder{i}" for i in range(8192)]
        with patch.object(publish.os, "listdir", return_value=listing):
            _, peak = measured(publish._check_spelling, self.root, "missing")
            self.assertLess(peak, 128 * 1024)
            with self.assertRaises(publish.PublishRefused) as caught:
                publish._check_spelling(self.root, "folder8191")
            self.assertEqual(caught.exception.code, "case_conflict")

    def test_hash_from_current_offset_through_short_final_block_is_bounded(self):
        payload = bytes(range(256)) * 16384 + b"end"
        with tempfile.TemporaryFile() as stream:
            stream.write(b"prefix")
            stream.write(payload)
            stream.seek(6)
            digest, peak = measured(publish._sha_of_fd, stream.fileno())
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertLess(peak, 256 * 1024)
            self.assertEqual(publish._sha_of_fd(stream.fileno()), hashlib.sha256(b"").hexdigest())

    def test_short_writes_land_every_byte_and_post_commit_verification_is_fresh(self):
        mount = overlay.Mount(capture.capture_tree(self.root))
        data = bytes(range(256))
        mount.main.commit({"/dir/f": data}, 0)
        plan = publish.prepare_publish(mount, mount.main, self.root)
        token = publish.issue_approval(plan, approved=True)
        real_write = os.write
        host_digest = publish._host_digest

        def short_write(fd, view):
            return real_write(fd, view[:17])

        def edit_then_verify(plan):
            self.assertEqual(tree_bytes(self.root), {"dir": "<dir>", "dir/f": data})
            write(self.root, "other", b"concurrent")
            return host_digest(plan)

        with patch.object(publish.os, "write", short_write), patch.object(publish, "_host_digest", edit_then_verify):
            result = publish.materialize(plan, token)
        self.assertEqual((result.written, result.verified), (("/dir/f",), False))

    def test_link_seen_after_staging_is_refused_before_open(self):
        from types import SimpleNamespace

        target = write(self.root, "f", b"before")
        mount = overlay.Mount(capture.capture_tree(self.root))
        mount.main.commit({"/f": b"after"}, 0)
        plan = publish.prepare_publish(mount, mount.main, self.root)
        token = publish.issue_approval(plan, approved=True)
        fsync, lstat, open_fd = os.fsync, os.lstat, os.open
        staged = False

        def sync(fd):
            nonlocal staged
            fsync(fd)
            staged = True

        def swapped(path, **kwargs):
            info = lstat(path, **kwargs)
            if staged and path == target:
                return SimpleNamespace(
                    st_mode=stat.S_IFLNK, st_dev=info.st_dev, st_ino=info.st_ino,
                    st_nlink=info.st_nlink, st_size=info.st_size,
                    st_file_attributes=0, st_reparse_tag=0,
                )
            return info

        def guarded_open(path, *args, **kwargs):
            if staged and path == target:
                self.fail("opened the link after staging")
            return open_fd(path, *args, **kwargs)

        with (patch.object(os, "fsync", sync), patch.object(os, "lstat", swapped),
              patch.object(os, "open", guarded_open), self.assertRaises(publish.PublishRefused) as caught):
            publish.materialize(plan, token, platform="nt")
        self.assertTrue(staged)
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         ("host_changed", "/f is no longer a plain file"))
        self.assertEqual(tree_bytes(self.root), {"f": b"before"})

    def test_in_place_edit_of_displaced_file_is_rehashed_and_restored(self):
        target = write(self.root, "f", b"before")
        mount = overlay.Mount(capture.capture_tree(self.root))
        mount.main.commit({"/f": b"approved"}, 0)
        plan = publish.prepare_publish(mount, mount.main, self.root)
        token = publish.issue_approval(plan, approved=True)
        rename = os.rename

        def edit_backup(src, dst):
            rename(src, dst)
            if src == target:
                with open(dst, "wb") as stream:
                    stream.write(b"edited")

        with patch.object(publish.os, "rename", edit_backup), self.assertRaises(publish.PublishRefused) as caught:
            publish.materialize(plan, token, platform="nt")
        self.assertEqual(caught.exception.code, "host_changed")
        self.assertEqual(tree_bytes(self.root), {"f": b"edited"})
        with self.assertRaises(publish.ApprovalRefused) as replay:
            publish.materialize(plan, token, platform="nt")
        self.assertEqual(replay.exception.code, "replay_or_unknown")
