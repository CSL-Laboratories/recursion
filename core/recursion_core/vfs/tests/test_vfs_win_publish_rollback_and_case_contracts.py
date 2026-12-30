"""Contracts for the Windows one-file publish: rollback of new directories, read-only files, parent spelling.

Every test publishes with ``platform="nt"`` on every host. On a real Windows host NTFS itself refuses to
unlink a read-only file and to remove a directory that is held open. Elsewhere ``ntfs_rules`` adds those two
refusals around the publish, so the same assertions hold, and mean the same, on every host.
"""

import contextlib
import os
import stat
import unittest
from unittest import mock

from recursion_core.vfs import capture, guard, overlay, publish
from recursion_core.vfs.tests.support import TreeCase, outcome, read, tree_bytes, write

HELD = OSError(32, "injected sharing violation")


@contextlib.contextmanager
def ntfs_rules():
    """The two NTFS refusals this module is about, where the host does not make them itself."""
    if guard._win_handle_supported():
        yield
        return
    held = set()
    real_remove, real_rmdir = os.remove, os.rmdir
    real_pin, real_unpin = guard.PathGuard.pin, getattr(guard.PathGuard, "unpin", None)

    def remove(path, *args, **kwargs):
        if not os.lstat(path).st_mode & stat.S_IWRITE:
            raise PermissionError(13, "read-only file")
        real_remove(path, *args, **kwargs)

    def rmdir(path, *args, **kwargs):
        if path in held:
            raise PermissionError(13, "directory is held open")
        real_rmdir(path, *args, **kwargs)

    def pin(self, path):
        real_pin(self, path)
        held.add(path)

    def unpin(self, path):
        real_unpin(self, path)
        held.discard(path)

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(publish.os, "remove", remove))
        stack.enter_context(mock.patch.object(publish.os, "rmdir", rmdir))
        stack.enter_context(mock.patch.object(guard.PathGuard, "pin", pin))
        if real_unpin is not None:
            stack.enter_context(mock.patch.object(guard.PathGuard, "unpin", unpin))
        yield


class PublishCase(TreeCase):
    def plan(self, changes):
        mount = overlay.Mount(capture.capture_tree(self.root))
        branch = mount.fork(mount.main)
        branch.commit(changes, 0)
        return publish.prepare_publish(mount, branch, self.root)

    def publish(self, changes):
        plan = self.plan(changes)
        token = publish.issue_approval(plan, approved=True)
        with ntfs_rules():
            return publish.materialize(plan, token, platform="nt")

    def refused(self, changes):
        with self.assertRaises(publish.PublishRefused) as ctx:
            self.publish(changes)
        return ctx.exception

    def path(self, rel):
        return os.path.join(self.root, *rel.split("/"))

    def read_only(self, rel, data=b"old\n"):
        path = write(self.root, rel, data)
        os.chmod(path, stat.S_IREAD)
        return path

    def assert_writable(self, rel, expected):
        self.assertEqual(bool(os.lstat(self.path(rel)).st_mode & stat.S_IWRITE), expected, rel)


def failing(name, suffix, error=HELD):
    """Patch ``os.<name>`` to raise ``error`` for a first argument that ends in ``suffix``."""
    real = getattr(os, name)

    def call(path, *args, **kwargs):
        if str(path).endswith(suffix):
            raise error
        return real(path, *args, **kwargs)

    return mock.patch.object(publish.os, name, call)


@contextlib.contextmanager
def landing_fails():
    """The staged file cannot be moved onto its target, by either call a host uses for it."""
    with failing("rename", ".tmp"), failing("link", ".tmp"):
        yield


class FailedAddTests(PublishCase):
    def test_a_failed_add_removes_every_directory_it_made(self):
        self.make({"a.txt": b"a\n"})
        before = tree_bytes(self.root)
        with landing_fails():
            refusal = self.refused({"/deep/er/still/new.txt": b"new\n"})
        self.assertEqual(refusal.code, "rolled_back")
        self.assertEqual(tree_bytes(self.root), before)

    def test_a_failed_add_keeps_the_directories_that_were_there(self):
        self.make({"src/a.txt": b"a\n"})
        os.mkdir(self.path("src/empty"))
        before = tree_bytes(self.root)
        with landing_fails():
            refusal = self.refused({"/src/empty/made/new.txt": b"new\n"})
        self.assertEqual(refusal.code, "rolled_back")
        self.assertEqual(tree_bytes(self.root), before)

    def test_an_interrupted_add_removes_its_directories_and_stays_an_interrupt(self):
        self.make({"a.txt": b"a\n"})
        before = tree_bytes(self.root)
        with mock.patch.object(publish.os, "fsync", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.publish({"/deep/er/new.txt": b"new\n"})
        self.assertEqual(tree_bytes(self.root), before)

    def test_a_directory_another_writer_filled_is_kept_and_named(self):
        self.make({"a.txt": b"a\n"})
        real_fsync = os.fsync

        def race(fd):
            real_fsync(fd)
            write(self.root, "deep/er/new.txt", b"concurrent\n")

        with mock.patch.object(publish.os, "fsync", race):
            refusal = self.refused({"/deep/er/new.txt": b"new\n"})
        self.assertEqual(refusal.code, "rollback_incomplete")
        self.assertIn(self.path("deep/er"), refusal.detail)
        self.assertEqual(tree_bytes(self.root), {"a.txt": b"a\n", "deep": "<dir>", "deep/er": "<dir>",
                                                 "deep/er/new.txt": b"concurrent\n"})

    def test_unpin_lets_one_directory_go_and_holds_the_others(self):
        self.make({"dir/a": b"x"})
        outer, inner = self.path("dir"), self.path("dir/inner")
        os.mkdir(inner)
        with guard.PathGuard(self.root) as held:
            held.pin(outer)
            held.pin(inner)
            held.unpin(inner)
            held.unpin(inner)  # letting go twice is harmless
            os.rmdir(inner)
            held.verify()
            expected = {self.root, outer} if held.enabled else set()
            self.assertEqual((set(held.handles), set(held.paths)), (expected, expected))
            self.assertEqual(set(held._by_final.values()), expected)


class ReadOnlyFileTests(PublishCase):
    def test_a_read_only_file_is_modified_and_stays_read_only(self):
        self.read_only("src/a.txt")
        result = self.publish({"/src/a.txt": b"new\n"})
        self.assertTrue(result.verified)
        self.assertEqual(tree_bytes(self.root), {"src": "<dir>", "src/a.txt": b"new\n"})
        self.assert_writable("src/a.txt", False)

    def test_a_writable_file_stays_writable(self):
        self.make({"a.txt": b"old\n"})
        self.assertTrue(self.publish({"/a.txt": b"new\n"}).verified)
        self.assertEqual(tree_bytes(self.root), {"a.txt": b"new\n"})
        self.assert_writable("a.txt", True)

    def test_a_read_only_file_is_deleted(self):
        self.read_only("a.txt")
        self.make({"b.txt": b"b\n"})
        self.assertTrue(self.publish({"/a.txt": None}).verified)
        self.assertEqual(tree_bytes(self.root), {"b.txt": b"b\n"})

    def test_a_failure_before_landing_restores_content_and_attribute(self):
        self.read_only("a.txt")
        with landing_fails():
            refusal = self.refused({"/a.txt": b"new\n"})
        self.assertEqual(refusal.code, "rolled_back")
        self.assertEqual(tree_bytes(self.root), {"a.txt": b"old\n"})
        self.assert_writable("a.txt", False)

    def test_a_backup_that_cannot_be_unlinked_restores_content_and_attribute(self):
        for action, content in (("modify", b"new\n"), ("delete", None)):
            for writable in (False, True):
                with self.subTest(action=action, writable=writable):
                    rel = "%s_%s.txt" % (action, writable)
                    path = self.read_only(rel)
                    if writable:
                        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
                    before = tree_bytes(self.root)
                    real_rules = ntfs_rules

                    @contextlib.contextmanager
                    def rules():
                        with real_rules(), failing("remove", ".bak"):
                            yield

                    with mock.patch.dict(globals(), ntfs_rules=rules):
                        refusal = self.refused({"/" + rel: content})
                    self.assertEqual(refusal.code, "rolled_back")
                    self.assertEqual(tree_bytes(self.root), before)
                    self.assert_writable(rel, writable)

    def test_rollback_never_takes_back_a_file_another_writer_changed(self):
        self.make({"a.txt": b"old\n"})
        real_remove = os.remove

        def race(path, *args, **kwargs):
            if str(path).endswith(".bak"):
                write(self.root, "a.txt", b"concurrent\n")
                raise HELD
            return real_remove(path, *args, **kwargs)

        with mock.patch.object(publish.os, "remove", race):
            refusal = self.refused({"/a.txt": b"new\n"})
        self.assertEqual(refusal.code, "rollback_incomplete")
        self.assertEqual(read(self.root, "a.txt"), b"concurrent\n")
        backup, = (name for name in os.listdir(self.root) if name.startswith(publish.STAGE_PREFIX))
        self.assertIn(backup, refusal.detail)
        self.assertEqual(read(self.root, backup), b"old\n")


class ParentSpellingTests(PublishCase):
    def test_an_add_under_an_empty_directory_in_another_case_is_refused(self):
        self.make({"a.txt": b"a\n"})
        os.mkdir(self.path("Docs"))
        before = tree_bytes(self.root)
        self.assertEqual(outcome(self.publish, {"/docs/x": b"x\n"}), ("PublishRefused", "case_conflict"))
        self.assertEqual(tree_bytes(self.root), before)

    def test_a_nested_directory_in_another_case_is_refused(self):
        self.make({"src/a.txt": b"a\n"})
        os.makedirs(self.path("src/sub/leaf"))
        before = tree_bytes(self.root)
        for name in ("/src/SUB/x", "/src/Sub/leaf/x", "/src/sub/Leaf/x", "/src/Sub/new/x"):
            with self.subTest(name=name):
                self.assertEqual(outcome(self.publish, {name: b"x\n"}), ("PublishRefused", "case_conflict"))
                self.assertEqual(tree_bytes(self.root), before)

    def test_the_exact_spelling_and_a_new_directory_still_land(self):
        self.make({"a.txt": b"a\n"})
        os.mkdir(self.path("Docs"))
        for name in ("/Docs/x", "/Docs/Sub/x", "/docs2/x"):
            with self.subTest(name=name):
                self.assertTrue(self.publish({name: b"x\n"}).verified)
                self.assertEqual(tree_bytes(self.root)[name[1:]], b"x\n")

    def test_a_directory_listed_only_under_another_name_is_refused(self):
        # An 8.3 short name: the path opens, and the listing holds only the long name.
        self.make({"a.txt": b"a\n"})
        os.mkdir(self.path("LONGNA~1"))
        plan = self.plan({"/LONGNA~1/x": b"x\n"})
        with mock.patch.object(publish.os, "listdir", return_value=["a.txt", "longname directory"]):
            self.assertEqual(outcome(publish._publish_by_path, plan, "short"), ("PublishRefused", "case_conflict"))
        self.assertEqual(tree_bytes(self.root), {"a.txt": b"a\n", "LONGNA~1": "<dir>"})


if __name__ == "__main__":
    unittest.main()
