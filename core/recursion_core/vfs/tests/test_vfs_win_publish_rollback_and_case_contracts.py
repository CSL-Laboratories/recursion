"""Contracts for the Windows one-file publish: rollback of new directories, read-only files, parent spelling.

Every test publishes with ``platform="nt"`` on every host. On a real Windows host NTFS itself refuses to
unlink a read-only file, to remove a directory that is held open and to rename over an existing file.
Elsewhere ``ntfs_rules`` adds those refusals around the publish, so the same assertions hold, and mean the
same, on every host.
"""

import contextlib
import errno
import os
import stat
import unittest
from unittest import mock

from recursion_core.vfs import capture, guard, overlay, publish
from recursion_core.vfs.tests.support import TreeCase, outcome, read, tree_bytes, write

HELD = OSError(32, "injected sharing violation")


@contextlib.contextmanager
def ntfs_rules():
    """The NTFS refusals this module is about, where the host does not make them itself."""
    if guard._win_handle_supported():
        yield
        return
    held = set()
    real_remove, real_rmdir, real_rename = os.remove, os.rmdir, os.rename
    real_pin, real_unpin = guard.PathGuard.pin, getattr(guard.PathGuard, "unpin", None)

    def remove(path, *args, **kwargs):
        if not os.lstat(path).st_mode & stat.S_IWRITE:
            raise PermissionError(13, "read-only file")
        real_remove(path, *args, **kwargs)

    def rmdir(path, *args, **kwargs):
        if path in held:
            raise PermissionError(13, "directory is held open")
        real_rmdir(path, *args, **kwargs)

    def rename(src, dst, *args, **kwargs):
        if os.path.lexists(dst):
            raise FileExistsError(17, "the destination exists")
        real_rename(src, dst, *args, **kwargs)

    def pin(self, path):
        real_pin(self, path)
        held.add(path)

    def unpin(self, path):
        real_unpin(self, path)
        held.discard(path)

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(publish.os, "remove", remove))
        stack.enter_context(mock.patch.object(publish.os, "rmdir", rmdir))
        stack.enter_context(mock.patch.object(publish.os, "rename", rename))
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
    return hooked((name,), suffix, before=raising(error))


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


@contextlib.contextmanager
def hooked(names, suffix, before=None, after=None):
    """Run ``before`` and ``after`` around each ``os`` call in ``names`` whose first argument ends in ``suffix``."""
    def wrap(real):
        def call(path, *args, **kwargs):
            hit = str(path).endswith(suffix)
            if hit and before is not None:
                before(path)
            result = real(path, *args, **kwargs)
            if hit and after is not None:
                after(path)
            return result
        return call

    with contextlib.ExitStack() as stack:
        for name in names:
            stack.enter_context(mock.patch.object(publish.os, name, wrap(getattr(os, name))))
        yield


def raising(error):
    def call(_path):
        raise error
    return call


class RollbackRaceTests(PublishCase):
    """``publish`` adds ``ntfs_rules`` outside these hooks, so each hook sees the call NTFS would accept."""

    def stage_files(self):
        return {name[-3:]: name for name in os.listdir(self.root) if name.startswith(publish.STAGE_PREFIX)}

    def test_an_edit_between_the_rollback_check_and_its_move_is_never_deleted(self):
        def in_place(path):
            write(self.root, os.path.basename(path), b"concurrent\n")

        def replaced(path):
            in_place(path + ".other")
            os.replace(path + ".other", path)

        for edit in (in_place, replaced):
            with self.subTest(edit=edit.__name__):
                rel = edit.__name__
                self.make({rel: b"old\n"})
                with failing("remove", ".bak"), hooked(("rename", "link"), rel, before=self.only_landed(edit)):
                    refusal = self.refused({"/" + rel: b"new\n"})
                self.assertEqual(refusal.code, "rollback_incomplete")
                self.assertEqual(read(self.root, rel), b"concurrent\n")
                backup, = self.stage_files().values()
                self.assertEqual((backup[-3:], read(self.root, backup)), ("bak", b"old\n"))
                self.assertIn(backup, refusal.detail)
                os.remove(self.path(backup))

    @staticmethod
    def only_landed(action):
        """Skip the move that displaces the original: act only on the published content."""
        def call(path):
            if read(*os.path.split(path)) == b"new\n":
                action(path)
        return call

    def test_an_edit_that_cannot_be_put_back_stays_in_staging_and_is_named(self):
        self.make({"a.txt": b"old\n"})

        def edit(path):
            write(self.root, "a.txt", b"concurrent\n")

        def occupy(path):
            if read(self.root, os.path.basename(path)) == b"concurrent\n":
                write(self.root, "a.txt", b"third\n")
                raise FileExistsError(17, "occupied")

        with failing("remove", ".bak"), hooked(("rename", "link"), "a.txt", before=self.only_landed(edit)), \
                hooked(("rename", "link"), ".tmp", before=occupy):
            refusal = self.refused({"/a.txt": b"new\n"})
        self.assertEqual(refusal.code, "rollback_incomplete")
        files = self.stage_files()
        self.assertEqual({kind: read(self.root, name) for kind, name in files.items()},
                         {"bak": b"old\n", "tmp": b"concurrent\n"})
        self.assertEqual(read(self.root, "a.txt"), b"third\n")
        for name in files.values():
            self.assertIn(name, refusal.detail)

    def test_an_interrupt_after_the_backup_is_gone_keeps_the_published_file(self):
        self.make({"a.txt": b"old\n", "b.txt": b"b\n"})
        with hooked(("remove",), ".bak", after=raising(KeyboardInterrupt())):
            with self.assertRaises(KeyboardInterrupt) as ctx:
                self.publish({"/a.txt": b"new\n"})
            self.assertIn(self.path("a.txt"), ctx.exception.__notes__[0])
            with self.assertRaises(KeyboardInterrupt):
                self.publish({"/b.txt": None})
        self.assertEqual(tree_bytes(self.root), {"a.txt": b"new\n"})

    def test_new_content_survives_wherever_it_is_once_the_backup_is_gone(self):
        def lose(_path):
            os.unlink(self.path(self.stage_files()["bak"]))
        for hook, kept in ((hooked(("remove",), ".bak", after=raising(HELD)), "a.txt"),
                           (hooked(("rename",), "a.txt", after=lose), ".tmp")):
            with self.subTest(kept=kept):
                self.make({"a.txt": b"old\n"})
                with hook:
                    refusal = self.refused({"/a.txt": b"new\n"})
                (name, content), = tree_bytes(self.root).items()
                self.assertEqual((name[-len(kept):], content), (kept, b"new\n"))
                self.assertEqual((refusal.code, refusal.detail),
                                 ("rollback_incomplete", "recovery=%s; original=discarded" % self.path(name)))
                os.remove(self.path(name))

    def test_the_staged_file_survives_when_the_original_cannot_be_restored(self):
        for lost in (False, True):
            with self.subTest(lost=lost):
                self.make({"a.txt": b"old\n"})

                def restore(path):
                    if lost:
                        os.unlink(path)
                    raise HELD

                with failing("remove", ".bak"), hooked(("rename", "link"), ".bak", before=restore):
                    refusal = self.refused({"/a.txt": b"new\n"})
                self.assertEqual(refusal.code, "rollback_incomplete")
                files = self.stage_files()
                self.assertEqual({kind: read(self.root, name) for kind, name in files.items()},
                                 {"tmp": b"new\n"} if lost else {"tmp": b"new\n", "bak": b"old\n"})
                self.assertEqual(refusal.detail.count(publish.STAGE_PREFIX), len(files))
                self.assertEqual("original=discarded" in refusal.detail, lost)
                for name in files.values():
                    self.assertIn(name, refusal.detail)
                    os.remove(self.path(name))

    def test_an_interrupt_right_after_a_move_is_still_undone(self):
        self.make({"a.txt": b"old\n"})
        before = tree_bytes(self.root)
        interrupt = raising(KeyboardInterrupt())
        for name, calls, suffix in (("/a.txt", ("rename",), "a.txt"), ("/a.txt", ("rename", "unlink"), ".tmp"),
                                    ("/made/b.txt", ("rename", "unlink"), ".tmp")):
            with self.subTest(name=name, suffix=suffix), hooked(calls, suffix, after=interrupt), \
                    self.assertRaises(KeyboardInterrupt):
                self.publish({name: b"new\n"})
            self.assertEqual(tree_bytes(self.root), before)

    def test_an_attribute_that_cannot_be_put_back_is_reported(self):
        def chmod(path, mode, real=os.chmod):
            if str(path).endswith(".bak") and not mode & stat.S_IWRITE:
                raise HELD
            real(path, mode)

        for error in (HELD, KeyboardInterrupt()):
            for content in (b"new\n", None):
                with self.subTest(error=type(error).__name__, content=content):
                    path = self.read_only("a.txt")
                    with mock.patch.object(publish.os, "chmod", chmod), failing("remove", ".bak", error):
                        with self.assertRaises((publish.PublishRefused, KeyboardInterrupt)) as ctx:
                            self.publish({"/a.txt": content})
                    if error is HELD:
                        self.assertEqual((ctx.exception.code, ctx.exception.detail),
                                         ("rollback_incomplete", "attributes=" + path))
                    else:
                        self.assertIs(ctx.exception, error)
                        self.assertIn("attributes=" + path, error.__notes__[-1])
                    self.assertEqual(tree_bytes(self.root), {"a.txt": b"old\n"})
                    self.assert_writable("a.txt", True)

    def test_a_staging_name_another_writer_holds_is_left_alone(self):
        self.make({"a.txt": b"old\n"})
        for name in ("/a.txt", "/b.txt"):
            with self.subTest(name=name):
                plan = self.plan({name: b"new\n"})
                foreign = write(self.root, publish.STAGE_PREFIX + "taken.tmp", b"foreign\n")
                before = tree_bytes(self.root)
                self.assertEqual(outcome(publish._publish_by_path, plan, "taken"), ("PublishRefused", "rolled_back"))
                self.assertEqual(tree_bytes(self.root), before)
                os.remove(foreign)

    def test_a_new_directory_that_turns_up_in_another_case_is_refused(self):
        self.make({"a.txt": b"a\n"})
        before = tree_bytes(self.root)
        plan = self.plan({"/docs/x": b"x\n"})
        real, made = os.listdir, []

        def listdir(path):
            return [name.upper() if made and name == "docs" else name for name in real(path)]

        with hooked(("mkdir",), "docs", after=made.append), mock.patch.object(publish.os, "listdir", listdir):
            self.assertEqual(outcome(publish._publish_by_path, plan, "case"), ("PublishRefused", "case_conflict"))
        self.assertTrue(made)
        self.assertEqual(tree_bytes(self.root), before)


class ForeignStagingFileTests(PublishCase):
    """Another writer swaps a staging file by rename: its file is never deleted, and never called ours."""

    FOREIGN = b"foreign\n"

    def swap(self, kind):
        """Return a hook that puts another file at the staging name ending in ``kind``, once."""
        done = []

        def call(_path=None):
            name = next((name for name in os.listdir(self.root)
                         if name.startswith(publish.STAGE_PREFIX) and name.endswith(kind)), None)
            if name is not None and not done:
                done.append(name)
                os.replace(write(self.root, "other", self.FOREIGN), self.path(name))
        return call

    def after_close(self, action):
        """Run ``action`` after each ``os.close``: Windows replaces no file that is still open."""
        real = os.close

        def close(fd):
            real(fd)
            action()
        return mock.patch.object(publish.os, "close", close)

    def then(self, action, error=HELD):
        def call(path):
            action(path)
            raise error
        return call

    def check(self, hooks, content, left, replaced):
        """Publish ``content`` over a.txt under ``hooks``; ``left`` maps a.txt, bak and tmp to what they hold."""
        write(self.root, "a.txt", b"old\n")
        with contextlib.ExitStack() as stack:
            for hook in hooks:
                stack.enter_context(hook)
            refusal = self.refused({"/a.txt": content})
        found = tree_bytes(self.root)
        kinds = {name[-3:] if name.startswith(publish.STAGE_PREFIX) else name: name for name in found}
        self.assertEqual({kind: found[name] for kind, name in kinds.items()}, left)
        self.assertEqual(refusal.code, "rollback_incomplete")
        for kind, name in kinds.items():
            if kind != "a.txt":
                self.assertIn(self.path(name), refusal.detail)
        notes = [note for note in refusal.detail.split("; ") if note.startswith("replaced=")]
        self.assertEqual(notes, ["replaced=" + self.path(kinds[replaced])] if replaced else [])
        for name in found:
            os.remove(self.path(name))

    def test_same_file_accepts_only_the_expected_file(self):
        self.make({"a.txt": b"a\n", "b.txt": b"a\n"})
        first, second = self.path("a.txt"), self.path("b.txt")
        expected = guard.identity(first)
        self.assertIsNone(guard.same_file(first, expected))
        for path, wanted in ((second, expected), (first, None)):
            with self.assertRaises(OSError) as ctx:
                guard.same_file(path, wanted)
            self.assertEqual((ctx.exception.errno, ctx.exception.filename), (errno.ESTALE, path))
        os.remove(first)
        with self.assertRaises(FileNotFoundError):
            guard.same_file(first, expected)

    def test_a_backup_swapped_before_it_is_deleted_is_kept(self):
        for content, left in ((b"new\n", {"a.txt": b"new\n", "bak": self.FOREIGN}), (None, {"bak": self.FOREIGN})):
            with self.subTest(content=content):
                self.check([self.after_close(self.swap(".bak"))], content, left, "bak")
        with self.subTest("after landing"):
            self.check([hooked(("rename", "link"), ".tmp", after=self.swap(".bak"))], b"new\n",
                       {"a.txt": b"new\n", "bak": self.FOREIGN}, "bak")

    def test_a_backup_swapped_before_rollback_stops_it_before_any_change(self):
        for content, left in ((b"new\n", {"a.txt": b"new\n", "bak": self.FOREIGN}), (None, {"bak": self.FOREIGN})):
            with self.subTest(content=content):
                self.check([hooked(("remove",), ".bak", before=self.then(self.swap(".bak")))], content, left, "bak")
        with self.subTest("landing failed"):
            self.check([hooked(("rename", "link"), ".tmp", before=self.then(self.swap(".bak")))], b"new\n",
                       {"bak": self.FOREIGN, "tmp": b"new\n"}, "bak")

    def test_a_backup_swapped_during_rollback_is_not_restored(self):
        swap = self.swap(".bak")

        def landed(path):
            if read(self.root, os.path.basename(path)) == b"new\n":
                swap()
        self.check([failing("remove", ".bak"), hooked(("rename", "link"), "a.txt", before=landed)], b"new\n",
                   {"bak": self.FOREIGN, "tmp": b"new\n"}, "bak")

    def test_a_backup_swapped_at_the_restoring_move_is_kept_and_reported(self):
        for content, left in ((b"new\n", {"a.txt": self.FOREIGN, "tmp": b"new\n"}), (None, {"a.txt": self.FOREIGN})):
            with self.subTest(content=content):
                self.check([failing("remove", ".bak"), hooked(("rename", "link"), ".bak", before=self.swap(".bak"))],
                           content, left, "a.txt")

    def test_a_staged_file_swapped_before_landing_never_lands(self):
        self.check([self.after_close(self.swap(".tmp"))], b"new\n", {"a.txt": b"old\n", "tmp": self.FOREIGN}, "tmp")

    def test_a_staged_file_swapped_before_cleanup_is_kept(self):
        for label, hooks in (
                ("landing failed", [hooked(("rename", "link"), ".tmp", before=self.then(self.swap(".tmp")))]),
                ("original restored", [failing("remove", ".bak"),
                                       hooked(("rename", "link"), ".bak", before=self.swap(".tmp"))])):
            with self.subTest(label):
                self.check(hooks, b"new\n", {"a.txt": b"old\n", "tmp": self.FOREIGN}, "tmp")

    def test_a_file_that_takes_the_free_staging_name_is_kept(self):
        def occupy(path):
            write(self.root, os.path.basename(path)[:-4] + ".tmp", self.FOREIGN)
        self.check([hooked(("remove",), ".bak", before=self.then(occupy))], b"new\n",
                   {"a.txt": b"new\n", "bak": b"old\n", "tmp": self.FOREIGN}, None)

    def test_a_failed_add_keeps_a_swapped_staged_file_and_its_directory(self):
        def swap(path):
            os.replace(write(self.root, "other", self.FOREIGN), path)

        for error in (HELD, KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                with hooked(("rename", "link"), ".tmp", before=self.then(swap, error)), \
                        self.assertRaises((publish.PublishRefused, KeyboardInterrupt)) as ctx:
                    self.publish({"/made/b.txt": b"new\n"})
                staged, = os.listdir(self.path("made"))
                path = os.path.join(self.path("made"), staged)
                self.assertEqual(read(self.root, "made/" + staged), self.FOREIGN)
                report = ctx.exception.detail if error is HELD else error.__notes__[-1]
                self.assertIn("recovery=%s, %s; replaced=%s" % (path, self.path("made"), path), report)
                if error is HELD:
                    self.assertEqual(ctx.exception.code, "rollback_incomplete")
                os.remove(path)
                os.rmdir(self.path("made"))


if __name__ == "__main__":
    unittest.main()
