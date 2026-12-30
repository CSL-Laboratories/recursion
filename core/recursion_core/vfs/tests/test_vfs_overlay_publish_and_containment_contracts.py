"""Contracts for overlay isolation, case-only renames, containment, exact caps and whole-or-nothing publishes.

The path publish runs on every host (``platform="nt"``). The descriptor publish runs on real descriptors where the
host has them, once as the host lands files (with ``renameat2`` where it exists) and once without any exchange, and
through ``DescriptorBridge`` elsewhere, so no case is skipped on any host.
"""

import contextlib
import ctypes  # noqa: F401 - loaded before anything reads a renamed host
import errno
import os
import shutil
import stat
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.vfs import capture, names, ops, overlay, publish
from recursion_core.vfs.tests.support import TreeCase, read, tree_bytes, write
from recursion_core.vfs.tests.test_review import DescriptorBridge

NATIVE_FD = publish._by_fd_supported()
FD_LANES = ("exchange", "link") if NATIVE_FD else ("bridge",)
WALKS = (False, True) if capture._by_fd_supported() else (False,)
REAL_WINDOWS = hasattr(sys, "getwindowsversion")  # False under the simulation, which only renames the host
JOIN_S = 60


class Stop(BaseException):
    """An interruption that is not an ``Exception``."""


def tried(call, *args, **kwargs):
    """``"ok"``, or the code of a refusal, or the class name of anything else that was raised."""
    try:
        call(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - every outcome becomes a value to assert on
        return getattr(exc, "code", type(exc).__name__)
    return "ok"


def mount_of(files):
    return overlay.Mount(capture.snapshot_from_files(files))


def contents(target):
    view = target.view() if type(target) is overlay.Branch else target
    return {name: blob.data for name, blob in view.items()}


def unlink_dir(link):
    (os.rmdir if REAL_WINDOWS else os.unlink)(link)


def file_ids(root):
    return {rel: os.stat(os.path.join(root, *rel.split("/"))).st_ino for rel in tree_bytes(root)}


@contextlib.contextmanager
def fault(name, when, error=None, before=lambda: None, after=lambda: None):
    """Once, when ``when(*args)`` holds, ``os.<name>`` raises ``error`` or runs ``before``/``after`` around itself."""
    real, fired = getattr(os, name), []

    def wrapped(*args, **kwargs):
        if fired or not when(*args):
            return real(*args, **kwargs)
        fired.append(args)
        if error is not None:
            raise error
        before()
        result = real(*args, **kwargs)
        after()
        return result

    with mock.patch.object(os, name, wrapped):
        yield fired


def ends(position, suffix):
    return lambda *args: str(args[position]).endswith(suffix)


def run_threads(count, work):
    """Run ``work(index)`` on ``count`` threads; return what escaped. No thread outlives the call."""
    escaped = []

    def guarded(index):
        try:
            work(index)
        except BaseException as exc:  # noqa: BLE001 - reported by the caller's assertion
            escaped.append(repr(exc))

    threads = [threading.Thread(target=guarded, args=(i,), daemon=True) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN_S)
    return escaped + ["still running" for thread in threads if thread.is_alive()]


class IsolationTests(unittest.TestCase):
    def test_a_batch_is_seen_by_its_own_branch_only(self):
        base = {"/keep": b"k", "/d/x": b"x", "/d/y": b"y"}
        mount = mount_of(base)
        parent = mount.fork(mount.main)
        codes = [tried(parent.commit, {"/d/x": b"parent"}, 0)]
        held = parent.view()
        child, sibling = parent.fork(), parent.fork()
        codes += [tried(child.commit, {"/d/x": None, "/new": b"n"}, 0), tried(parent.commit, {"/d/y": None}, 1)]
        self.assertEqual(codes, ["ok"] * 3)
        self.assertEqual(contents(mount.main), base)
        self.assertEqual(contents(held), dict(base, **{"/d/x": b"parent"}))
        self.assertEqual(contents(sibling), contents(held))
        self.assertEqual(contents(parent), {"/keep": b"k", "/d/x": b"parent"})
        self.assertEqual(contents(child), {"/keep": b"k", "/d/y": b"y", "/new": b"n"})
        self.assertEqual((held.generation, parent.generation, child.generation), (1, 2, 1))
        self.assertEqual((child.parent, mount.branch(child.id)), (parent.id, child))

    def test_the_digest_names_the_visible_tree_and_not_its_history(self):
        base = {"/a": b"1", "/b": b"2"}
        mount = mount_of(base)
        branch = mount.fork(mount.main)
        seen = [branch.view().tree_digest()]
        for step, changes in enumerate(({"/a": None}, {"/c": b"3"}, {"/a": b"1", "/c": None})):
            branch.commit(changes, step)
            seen.append(branch.view().tree_digest())
        self.assertEqual(seen[0], mount.base.tree_digest)
        self.assertEqual(seen[3], seen[0])
        self.assertEqual(len(set(seen)), 3)
        self.assertEqual(seen[2], capture.snapshot_from_files({"/b": b"2", "/c": b"3"}).tree_digest)

    def test_a_listing_merges_base_and_overlay_inside_the_directory_only(self):
        mount = mount_of({"/d/b": b"", "/d/d": b"", "/d-/x": b"", "/d0": b"", "/e": b""})
        branch = mount.fork(mount.main)
        changes = {"/d/a": b"", "/d/b": b"new", "/d/c": b"", "/d/d": None, "/d/e/f": b"", "/d!": b""}
        self.assertEqual(tried(branch.commit, changes, 0), "ok")
        got = [(name, blob.data) for name, blob in branch.view().iter_files("/d")]
        self.assertEqual(got, [("/d/a", b""), ("/d/b", b"new"), ("/d/c", b""), ("/d/e/f", b"")])
        self.assertEqual(ops.ls(branch, "/d"), (("a", "file"), ("b", "file"), ("c", "file"), ("e", "dir")))
        self.assertEqual([branch.view().kind(n) for n in ("/", "/d", "/d/d", "/d/e")], ["dir", "dir", None, "dir"])


class CaseRenameContractTests(unittest.TestCase):
    def test_a_case_only_rename_needs_the_old_spelling_removed(self):
        mount = mount_of({"/Docs/Readme": b"r", "/Docs/other": b"o"})
        branch = mount.fork(mount.main)
        self.assertEqual(tried(branch.commit, {"/Docs/README": b"r"}, 0), "case_conflict")
        self.assertEqual(tried(branch.commit, {"/docs/README": b"r", "/Docs/Readme": None}, 0), "case_conflict")
        self.assertEqual((branch.generation, contents(branch)), (0, contents(mount.main)))
        # The writes are given first: the removal still goes first.
        self.assertEqual(tried(branch.commit, {"/Docs/README": b"r", "/Docs/Readme": None}, 0), "ok")
        self.assertEqual(contents(branch), {"/Docs/README": b"r", "/Docs/other": b"o"})
        moved = {"/docs/README": b"r", "/docs/other": b"o", "/Docs/README": None, "/Docs/other": None}
        self.assertEqual(tried(branch.commit, moved, 1), "ok")
        self.assertEqual(contents(branch), {"/docs/README": b"r", "/docs/other": b"o"})

    def test_a_fork_keeps_the_spellings_its_parent_added(self):
        mount = mount_of({"/base": b""})
        parent = mount.fork(mount.main)
        parent.commit({"/Lib/One": b"1"}, 0)
        child = parent.fork()
        clashes = [tried(child.commit, {name: b"2"}, 0) for name in ("/lib/two", "/Lib/one", "/LIB", "/BASE/x")]
        self.assertEqual(clashes, ["case_conflict"] * 4)
        self.assertEqual(tried(child.commit, {"/Lib/two": b"2"}, 0), "ok")
        self.assertEqual(tried(mount.fork(mount.main).commit, {"/lib/two": b"2"}, 0), "ok")

    def test_a_file_and_a_directory_change_places_only_when_the_place_is_free(self):
        mount = mount_of({"/f": b"f", "/d/x": b"x", "/d/y": b"y"})
        branch = mount.fork(mount.main)
        self.assertEqual(tried(branch.commit, {"/f/in": b""}, 0), "not_a_directory")
        self.assertEqual(tried(branch.commit, {"/d": b""}, 0), "is_a_directory")
        self.assertEqual(tried(branch.commit, {"/d": b"", "/d/x": None}, 0), "is_a_directory")
        swap = {"/f/in": b"i", "/f": None, "/d": b"d", "/d/x": None, "/d/y": None}
        self.assertEqual(tried(branch.commit, swap, 0), "ok")
        self.assertEqual(contents(branch), {"/f/in": b"i", "/d": b"d"})

    def test_a_patch_renames_by_case_as_a_removal_and_an_addition(self):
        mount = mount_of({"/Name": b"one\n"})
        named = b"--- a/Name\n+++ b/NAME\n@@ -1 +1 @@\n one\n"
        split = b"--- /dev/null\n+++ b/NAME\n@@ -0,0 +1 @@\n+one\n--- a/Name\n+++ /dev/null\n@@ -1 +0,0 @@\n-one\n"
        self.assertEqual(tried(ops.apply_patch, mount.main, named, expected_generation=0), "rename_unsupported")
        self.assertEqual(tried(ops.apply_patch, mount.main, split, expected_generation=0), "ok")
        self.assertEqual((contents(mount.main), mount.main.generation), ({"/NAME": b"one\n"}, 1))


class CapTests(TreeCase):
    def test_each_capture_cap_admits_its_exact_size_and_refuses_one_less(self):
        self.make({"a": b"abc", "d/b": b"abc", ".git/big": b"g" * 100})
        caps = (("max_files", 2, "too_many_files"), ("max_file_bytes", 3, "file_too_large"),
                ("max_total_bytes", 6, "too_large"), ("max_dirs", 1, "too_many_dirs"))
        for by_fd in WALKS:
            for cap, exact, code in caps:
                with self.subTest(by_fd=by_fd, cap=cap):
                    got = [tried(capture.capture_tree, self.root, by_fd=by_fd, **{cap: size})
                           for size in (exact, exact - 1)]
                    self.assertEqual(got, ["ok", code])

    def test_a_file_that_grows_is_dropped_at_the_first_excess_block(self):
        budget = capture._Budget(9, 100, 100)
        budget.admit("/f", 4)
        for blocks, reads, expected in (((b"ab", b"cd", b""), 3, "ok"), ((b"ab", b""), 2, "changed"),
                                        ((b"abcde",) + (b"x",) * 5 + (b"",), 1, "changed")):
            with self.subTest(blocks=blocks[0]), mock.patch.object(os, "read", side_effect=blocks) as counted:
                self.assertEqual(tried(capture._read_fd, 0, "/f", 4, budget), expected)
                self.assertEqual(counted.call_count, reads)

    def test_name_bounds_are_exact(self):
        limits = ((lambda n: "/" + "c" * n, names.MAX_COMPONENT_CHARS, 255, "component_length"),
                  (lambda n: "/x" * n, names.MAX_DEPTH, 128, "depth"),
                  (lambda n: ("/" + "c" * 200) * 20 + "/" + "e" * (n - 4021), names.MAX_NAME_CHARS, 4096, "length"))
        for build, limit, expected, code in limits:
            with self.subTest(code=code):
                self.assertEqual(limit, expected)
                self.assertEqual([tried(names.canonical, build(limit + i)) for i in (0, 1)], ["ok", code])


class PublishCase(TreeCase):
    """One checkout ``root/work``; ``root`` around it stands for the rest of the host."""

    def setUp(self):
        super().setUp()
        self.work = self.sub("work")

    def link(self, target, link):
        """A junction on a real Windows host (no privilege needed), a symbolic link elsewhere."""
        if REAL_WINDOWS:
            import _winapi
            _winapi.CreateJunction(target, link)
        else:
            os.symlink(target, link)
        self.links.append(link)

    def planned(self, files, changes, exclude=(".git",)):
        self.make(files, self.work)
        self.mount = overlay.Mount(capture.capture_tree(self.work, exclude=exclude))
        branch = self.mount.fork(self.mount.main)
        branch.commit(changes, 0)
        return publish.prepare_publish(self.mount, branch, self.work)

    def refused(self, plan, platform="nt"):
        """The code and the detail of the refusal of one approved publish."""
        try:
            token = publish.issue_approval(plan, approved=True)
            self.result = publish.materialize(plan, token, platform=platform)
        except (Exception, Stop) as exc:  # noqa: BLE001 - the caller asserts on the value
            return getattr(exc, "code", type(exc).__name__), getattr(exc, "detail", "")
        return "ok", ""

    @contextlib.contextmanager
    def lane(self, lane):
        """Set one way to publish up; the value is the platform to name."""
        if lane == "path":
            yield "nt"
            return
        with contextlib.ExitStack() as stack:
            if lane == "bridge":
                stack.enter_context(DescriptorBridge())
            if lane != "exchange":
                stack.enter_context(mock.patch.object(publish, "_rename2_fn", return_value=None))
            # The probe looks functions up by identity, and a fault wraps some of them.
            stack.enter_context(mock.patch.object(publish, "_by_fd_supported", return_value=True))
            yield "posix"

    def after_verify(self, act):
        """Run ``act`` between the whole-tree check and the first write."""
        real = publish._verify_host

        def verify(plan):
            real(plan)
            act()
        return mock.patch.object(publish, "_verify_host", verify)


class ContainmentTests(PublishCase):
    def test_a_capture_never_reads_through_a_directory_link(self):
        outside = self.sub("outside")
        write(outside, "secret", b"s")
        self.make({"a": b"a", "deep/b": b"b"}, self.work)
        self.link(outside, os.path.join(self.root, "alias"))
        for by_fd in WALKS:
            with self.subTest(by_fd=by_fd):
                self.assertEqual(tried(capture.capture_tree, self.links[0], by_fd=by_fd), "link")
        for index, place in enumerate((("top",), ("deep", "in"), (".git",)), 1):
            self.link(outside, os.path.join(self.work, *place))
            for by_fd in WALKS:
                with self.subTest(place=place, by_fd=by_fd):
                    self.assertEqual(tried(capture.capture_tree, self.work, exclude=(), by_fd=by_fd), "link")
                    if place == (".git",):  # an excluded top-level name is never looked at
                        self.assertEqual(sorted(capture.capture_tree(self.work, by_fd=by_fd).files), ["/a", "/deep/b"])
            unlink_dir(self.links[index])

    def test_only_a_top_level_name_is_excluded(self):
        self.make({".git/x": b"1", "sub/.git/x": b"2", "build/y": b"3"}, self.work)
        for by_fd in WALKS:
            with self.subTest(by_fd=by_fd):
                base = capture.capture_tree(self.work, exclude=(".git", "build"), by_fd=by_fd)
                self.assertEqual(base.names, ("/sub/.git/x",))

    def test_every_reparse_mark_alone_makes_a_link(self):
        plain = {"st_mode": stat.S_IFDIR, "st_file_attributes": 0x10, "st_reparse_tag": 0}
        marks = ({"st_mode": stat.S_IFLNK}, {"st_file_attributes": 0x410}, {"st_reparse_tag": 0xA0000003})
        self.assertFalse(capture._is_link(SimpleNamespace(**plain)))
        self.assertTrue(publish._plain(SimpleNamespace(**plain), self.work))
        self.assertEqual([capture._is_link(SimpleNamespace(**dict(plain, **mark))) for mark in marks], [True] * 3)
        self.assertEqual([publish._plain(SimpleNamespace(**dict(plain, **mark)), self.work) for mark in marks[:2]],
                         [False] * 2)

    def test_a_parent_swapped_for_a_link_never_carries_a_write_outside(self):
        for number, changes in enumerate(({"/d/f": b"new"}, {"/d/f": None}, {"/d/add": b"new"})):
            for platform in ("nt", "posix") if NATIVE_FD else ("nt",):
                with self.subTest(changes=changes, platform=platform):
                    plan = self.planned({"d/f": b"old"}, changes)
                    held = os.path.join(self.work, "d")
                    outside = os.path.join(self.root, "out-%d-%s" % (number, platform))

                    def swap():
                        os.rename(held, outside)
                        self.link(outside, held)

                    with self.after_verify(swap):
                        code, _ = self.refused(plan, platform)
                    left = os.listdir(self.work)
                    unlink_dir(held)
                    self.assertEqual(code, "host_changed" if platform == "nt" else "rolled_back")
                    self.assertEqual((tree_bytes(outside), left), ({"f": b"old"}, ["d"]))

    def test_a_file_that_gained_a_second_name_is_left_alone(self):
        for number, lane in enumerate(("path",) + FD_LANES):
            for changes in ({"/f": b"new"}, {"/f": None}):
                plan = self.planned({"f": b"old"}, changes)
                with self.subTest(lane=lane, changes=changes), self.lane(lane) as platform:
                    alias = os.path.join(self.root, "alias-%d-%s" % (number, plan.changes[0].action))
                    with self.after_verify(lambda: os.link(os.path.join(self.work, "f"), alias)):
                        code, detail = self.refused(plan, platform)
                    self.assertIn("host_changed" if lane != "path" else "plain file", detail)
                    self.assertEqual(code, "rolled_back" if lane != "path" else "host_changed")
                    self.assertEqual((tree_bytes(self.work), os.stat(alias).st_nlink), ({"f": b"old"}, 2))
                    os.unlink(alias)

    def test_an_equal_tree_in_another_directory_is_not_the_captured_root(self):
        plan = self.planned({"f": b"old"}, {"/f": b"new"})
        aside = os.path.join(self.root, "aside")
        os.rename(self.work, aside)
        shutil.copytree(aside, self.work)
        self.assertEqual(self.refused(plan), ("host_changed", "the root is another directory than the one captured"))
        self.assertEqual((tree_bytes(self.work), tree_bytes(aside)), ({"f": b"old"},) * 2)


class PathRollbackTests(PublishCase):
    LANDING = "rename" if os.name == "nt" else "link"

    def test_a_fault_at_any_step_restores_the_same_files(self):
        fail = OSError(errno.EIO, "injected")
        plans = {"add": {"/n/m/x": b"new"}, "modify": {"/f": b"new"}, "delete": {"/f": None}}
        steps = (("add", "mkdir", ends(0, "m")), ("add", "open", ends(0, ".tmp")), ("add", "fsync", lambda *_: True),
                 ("add", self.LANDING, ends(1, "x")), ("modify", "write", lambda *_: True),
                 ("modify", "rename", ends(1, ".bak")), ("modify", self.LANDING, ends(1, "f")),
                 ("delete", "rename", ends(1, ".bak")), ("delete", "remove", ends(0, ".bak")))
        for error, expected in ((fail, "rolled_back"), (Stop(), "Stop")):
            for action, name, when in steps:
                with self.subTest(action=action, step=name, error=type(error).__name__):
                    plan = self.planned({"f": b"old", "k/keep": b"k"}, plans[action])
                    before = tree_bytes(self.work), file_ids(self.work)
                    with fault(name, when, error) as fired:
                        got = self.refused(plan)[0]
                    self.assertEqual((len(fired), got), (1, expected))
                    if REAL_WINDOWS and action == "add":
                        # The held handles can keep a new directory in place there; it must at least be empty.
                        for made in ("n/m", "n"):
                            with contextlib.suppress(OSError):
                                os.rmdir(os.path.join(self.work, made))
                    self.assertEqual((tree_bytes(self.work), file_ids(self.work)), before)

    def test_a_file_made_in_the_gap_is_kept_and_the_original_is_named(self):
        plan = self.planned({"f": b"old"}, {"/f": b"new"})
        host = mock.patch.object(os, "name", "nt" if REAL_WINDOWS else "posix")  # a POSIX rename overwrites
        with host, fault("rename", ends(1, ".bak"), after=lambda: write(self.work, "f", b"rival")):
            code, detail = self.refused(plan)
        kept = detail.partition("recovery=")[2]
        self.assertEqual(tree_bytes(self.work), {"f": b"rival", os.path.basename(kept): b"old"})
        self.assertEqual((code, os.path.dirname(kept)), ("rollback_incomplete", self.work))

    def test_an_equal_file_swapped_in_after_the_check_is_put_back(self):
        plan = self.planned({"f": b"old"}, {"/f": b"new"})
        rival = write(self.root, "rival", b"old")
        rival_id = os.stat(rival).st_ino
        with fault("rename", ends(1, ".bak"), before=lambda: os.replace(rival, os.path.join(self.work, "f"))):
            self.assertEqual(self.refused(plan)[0], "host_changed")
        self.assertEqual((tree_bytes(self.work), file_ids(self.work)), ({"f": b"old"}, {"f": rival_id}))

    def test_a_tree_that_missed_the_target_is_reported(self):
        plan = self.planned({"f": b"old"}, {"/f": b"new"})
        with fault("remove", ends(0, ".bak"), after=lambda: write(self.work, "late", b"rival")):
            self.assertEqual(self.refused(plan), ("ok", ""))
        self.assertEqual((self.result.written, self.result.verified), (("/f",), False))

    def test_an_added_name_that_appeared_is_not_overwritten(self):
        plan = self.planned({"f": b"old"}, {"/n/x": b"new"})
        with self.after_verify(lambda: write(self.work, "n/x", b"rival")):
            self.assertEqual(self.refused(plan)[0], "host_changed")
        self.assertEqual(tree_bytes(self.work), {"f": b"old", "n": "<dir>", "n/x": b"rival"})


class TransactionRollbackTests(PublishCase):
    FILES = {"a": b"old a", "gone": b"old g", "k/keep": b"k", "z": b"old z"}
    CHANGES = {"/a": b"new a", "/gone": None, "/n/m/x": b"new x", "/z": b"new z"}

    @contextlib.contextmanager
    def landing_fault(self, leaf, error):
        """Fail once as ``leaf`` lands, whichever call would land it."""
        real, fired = publish._rename2, []

        def exchange(fn, src_fd, src, dst_fd, dst, flags):
            if fn is not None and dst == leaf and not fired:
                fired.append(leaf)
                raise error
            return real(fn, src_fd, src, dst_fd, dst, flags)

        with mock.patch.object(publish, "_rename2", exchange), \
                fault("link", lambda src, dst: dst == leaf and src[0] == "f", error) as linked, \
                fault("rename", lambda src, dst: src == leaf and dst[0] == "d", error) as removed:
            yield lambda: len(fired) + len(linked) + len(removed)

    def test_a_fault_on_any_file_restores_all_and_the_next_approval_lands_all(self):
        for lane in FD_LANES:
            plan = self.planned(self.FILES, self.CHANGES)
            before = tree_bytes(self.work), file_ids(self.work)
            with self.lane(lane):
                for leaf in ("a", "gone", "x", "z"):
                    for error, expected in ((OSError(errno.EIO, "injected"), "rolled_back"), (Stop(), "Stop")):
                        with self.subTest(lane=lane, leaf=leaf, expected=expected):
                            with self.landing_fault(leaf, error) as fired:
                                got = self.refused(plan, "posix")[0]
                            self.assertEqual((fired(), got), (1, expected))
                            self.assertEqual((tree_bytes(self.work), file_ids(self.work)), before)
                self.assertEqual(self.refused(plan, "posix"), ("ok", ""))
            swaps = lane == "exchange" and publish._rename2_fn() is not None  # macOS has descriptors, not renameat2
            self.assertEqual((self.result.written, self.result.deleted, self.result.verified, self.result.method),
                             (("/a", "/n/m/x", "/z"), ("/gone",), True, "exchange" if swaps else "replace"))
            self.assertEqual(tree_bytes(self.work), {"a": b"new a", "k": "<dir>", "k/keep": b"k", "n": "<dir>",
                                                     "n/m": "<dir>", "n/m/x": b"new x", "z": b"new z"})
            shutil.rmtree(os.path.join(self.work, "n"))

    def test_a_rollback_reopens_the_parents_it_let_go(self):
        for lane in FD_LANES:
            plan = self.planned({"f": b"old"}, {"/p%02d/in/x%02d" % (i, i): b"%d" % i for i in range(20)})
            with self.subTest(lane=lane), self.lane(lane):
                with self.landing_fault("x19", OSError(errno.EIO, "injected")) as fired:
                    self.assertEqual(self.refused(plan, "posix")[0], "rolled_back")
                self.assertEqual((fired(), tree_bytes(self.work)), (1, {"f": b"old"}))

    def test_a_late_stranger_undoes_the_publish_and_stays(self):
        for lane in FD_LANES:
            plan = self.planned(self.FILES, self.CHANGES)
            before, real, calls = tree_bytes(self.work), publish.capture_tree, []

            def capture_late(*args, **kwargs):
                calls.append(args)
                if len(calls) == 2:  # the first call checks the host, the second the landed tree
                    write(self.work, "late", b"rival")
                return real(*args, **kwargs)

            with self.subTest(lane=lane), self.lane(lane):
                with mock.patch.object(publish, "capture_tree", capture_late):
                    self.assertEqual(self.refused(plan, "posix"), ("rolled_back", "host_changed"))
                self.assertEqual(tree_bytes(self.work), dict(before, late=b"rival"))
            os.unlink(os.path.join(self.work, "late"))

    def test_a_case_only_rename_lands_whole_or_not_at_all(self):
        write(self.work, "Name", b"n")
        folds = os.path.exists(os.path.join(self.work, "NAME"))
        for lane in FD_LANES:
            plan = self.planned({"Name": b"n"}, {"/NAME": b"n", "/Name": None})
            self.assertEqual([(c.name, c.action) for c in plan.changes], [("/NAME", "add"), ("/Name", "delete")])
            self.assertEqual(self.refused(plan, "nt")[0], "windows_multi_file")
            with self.subTest(lane=lane), self.lane(lane):
                self.assertEqual(self.refused(plan, "posix")[0], "rolled_back" if folds else "ok")
            self.assertEqual(os.listdir(self.work), ["Name"] if folds else ["NAME"])
            os.unlink(os.path.join(self.work, os.listdir(self.work)[0]))


class PlanAndContentionTests(PublishCase):
    def test_an_excluded_folder_may_change_during_review(self):
        for lane in ("path",) + FD_LANES:
            plan = self.planned({"f": b"old", "build/o": b"1"}, {"/f": b"new"}, exclude=("build",))
            write(self.work, "build/o", b"2")
            with self.subTest(lane=lane), self.lane(lane) as platform:
                self.assertEqual(self.refused(plan, platform), ("ok", ""))
                self.assertTrue(self.result.verified)
                self.assertEqual((read(self.work, "f"), read(self.work, "build/o")), (b"new", b"2"))

    def test_one_token_shared_by_many_threads_publishes_once(self):
        plan = self.planned({"f": b"old"}, {"/f": b"new"})
        token = publish.issue_approval(plan, approved=True)
        gate, codes, held, real = threading.Barrier(8), [], [], publish._publish_by_path

        def land(*args):
            held.append(self.mount.write_lock.locked())
            return real(*args)

        def work(_):
            gate.wait(JOIN_S)
            codes.append(tried(publish.materialize, plan, token, platform="nt"))

        with mock.patch.object(publish, "_publish_by_path", land):
            self.assertEqual(run_threads(8, work), [])
        self.assertEqual(sorted(codes), ["ok"] + ["replay_or_unknown"] * 7)
        self.assertEqual((held, tree_bytes(self.work), self.mount.tokens), ([True], {"f": b"new"}, {}))

    def test_each_round_of_equal_generations_has_one_winner(self):
        branch = mount_of({"/n": b"start"}).main
        workers, rounds = 8, 12
        gate, lock, won, seen = threading.Barrier(workers), threading.Lock(), [], []

        def work(index):
            for number in range(rounds):
                gate.wait(JOIN_S)
                view = branch.view()
                gate.wait(JOIN_S)  # every thread now holds the same head
                mine = b"%d-%d" % (index, number)
                code = tried(branch.commit, {"/n": mine, "/w/%d" % number: mine}, view.generation)
                gate.wait(JOIN_S)
                with lock:
                    seen.append((number, code, view.generation, ops.cat(branch, "/n")))
                    if code == "ok":
                        won.append((number, mine))

        self.assertEqual(run_threads(workers, work), [])
        self.assertEqual([number for number, _ in sorted(won)], list(range(rounds)))
        winners = dict(won)
        self.assertEqual({(n, gen, data) for n, _, gen, data in seen}, {(n, n, winners[n]) for n in range(rounds)})
        self.assertEqual({code for _, code, _, _ in seen}, {"ok", "stale_generation"})
        self.assertEqual(branch.generation, rounds)
        self.assertEqual(contents(branch), {"/n": winners[rounds - 1], **{"/w/%d" % n: winners[n] for n in winners}})


if __name__ == "__main__":
    unittest.main()
