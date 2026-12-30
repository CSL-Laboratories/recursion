"""Contracts for linear handle checks, linear case-only renames, the .git skip and the directory cap."""

import ctypes  # noqa: F401 - loaded before any test renames the host, which changes how ctypes imports
import os
import random
import sys
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.vfs import capture, guard, names, overlay, publish
from recursion_core.vfs.tests.support import TreeCase, WINDOWS_ONLY, outcome, tree_bytes
from recursion_core.workspace import _flight_workspace_capture as flight

WINDOWS = guard._win_handle_supported()
MIN_SPEEDUP = 5.0


def timed(call, rounds=1):
    """The best wall time of ``rounds`` calls, and the last result."""
    best = float("inf")
    for _ in range(rounds):
        started = time.perf_counter()
        result = call()
        best = min(best, time.perf_counter() - started)
    return best, result


def reference_verify_fd(self, fd):
    """The former check: every held directory, then the file, then the root, for each opened file."""
    import msvcrt
    with self._lock:
        self.verify()
        api = guard._api()
        handle = msvcrt.get_osfhandle(fd)
        guard._plain_handle(api, handle)
        if self.prefix is None or not guard._final(api, handle).startswith(guard._child_prefix(self.prefix)):
            raise OSError("file handle escaped root")
        if guard._final(api, self.handles[self.root]) != self.prefix:
            raise OSError("root handle moved")


def reference_check_place(view, name, *_):
    """The former placement check: every spelling is looked up again for every write."""
    for spelled in names.ancestors(name):
        if view.lookup(spelled) is not None:
            raise overlay.VfsError("not_a_directory", "%s is a file, so %s cannot be made" % (spelled, name))
    if view.has_files_under(name):
        raise overlay.VfsError("is_a_directory", "%s is a directory" % name)
    for spelled in names.ancestors(name) + (name,):
        key = spelled.lower()
        for other in (view.base.case_index.get(key), overlay.avl_get(view.head.case_root, key)):
            if other is not None and other != spelled and view.kind(other) is not None:
                raise names.NameRefused("case_conflict", "%r and %r differ only in case" % (other, spelled))


class FakeHandles:
    """Handles without Windows: a path is its own handle and ``moved`` changes where one resolves."""

    def __init__(self, case):
        self.root = guard._normalized(os.path.realpath("root"))
        self.moved, self.checks, self.closed = {}, [], []
        api = mock.Mock()
        api.CreateFileW.side_effect = lambda path, *_: path
        api.CloseHandle.side_effect = self.closed.append
        for patch in (mock.patch.object(guard, "_api", return_value=api),
                      mock.patch.object(guard, "_plain_handle"),
                      mock.patch.object(guard, "_final", self.final),
                      mock.patch.dict(sys.modules, msvcrt=SimpleNamespace(get_osfhandle=lambda fd: fd))):
            patch.start()
            case.addCleanup(patch.stop)

    def final(self, api, handle):
        self.checks.append(handle)
        return self.moved.get(handle, self.root + handle[len("root"):])

    def held(self, *paths):
        held = guard.PathGuard("root")
        held.enabled = True
        held.__enter__()
        for path in paths:
            held.pin(path)
        self.checks.clear()
        return held


class GuardLogicTests(unittest.TestCase):
    """The order and the reach of the checks, on every host."""

    def setUp(self):
        self.fake = FakeHandles(self)

    def test_a_file_checks_its_own_path_and_not_its_siblings(self):
        held = self.fake.held("root\\a", "root\\a\\b", *["root\\s%d" % i for i in range(50)])
        held.verify_fd("root\\a\\b\\f")
        self.assertEqual(self.fake.checks, ["root\\a\\b\\f", "root\\a\\b", "root\\a", "root"])
        held.__exit__(None, None, None)

    def test_a_name_that_extends_a_held_directory_is_not_its_child(self):
        held = self.fake.held("root\\a", "root\\ab")
        held.verify_fd("root\\ab\\f")
        self.assertEqual(self.fake.checks, ["root\\ab\\f", "root\\ab", "root"])
        held.__exit__(None, None, None)

    def test_every_moved_handle_on_the_path_is_refused_at_once(self):
        outside = self.fake.root + "-outside"
        for moved in ("root\\a\\f", "root\\a", "root"):
            with self.subTest(moved=moved):
                self.fake.moved.clear()
                held = self.fake.held("root\\a", "root\\s")
                self.fake.moved[moved] = outside + "\\x"
                with self.assertRaises(OSError):
                    held.verify_fd("root\\a\\f")
                held.__exit__(OSError, OSError(), None)

    def test_close_checks_every_directory_once_and_refuses_a_moved_sibling(self):
        for moved in (False, True):
            with self.subTest(moved=moved):
                self.fake.moved.clear()
                self.fake.closed.clear()
                held = self.fake.held("root\\a", "root\\s")
                held.verify_fd("root\\a\\f")
                held.verify_fd("root\\a\\g")
                if moved:
                    self.fake.moved["root\\s"] = self.fake.root + "\\elsewhere"
                self.fake.checks.clear()
                if moved:
                    with self.assertRaisesRegex(OSError, "held directory moved"):
                        held.__exit__(None, None, None)
                else:
                    held.__exit__(None, None, None)
                self.assertEqual(self.fake.checks, ["root", "root\\a", "root\\s"])
                self.assertEqual(self.fake.closed, ["root\\s", "root\\a", "root"])
                self.assertEqual((held.handles, held.paths, held.prefix), ({}, {}, None))

    def test_verify_still_checks_every_directory_and_settles_the_close(self):
        held = self.fake.held("root\\a", "root\\s")
        held.verify_fd("root\\a\\f")
        self.fake.checks.clear()
        held.verify()
        self.assertEqual(self.fake.checks, ["root", "root\\a", "root\\s"])
        held.__exit__(None, None, None)
        self.assertEqual(len(self.fake.checks), 3)
        held = self.fake.held("root\\a", "root\\s")
        self.fake.moved["root\\s"] = self.fake.root
        with self.assertRaisesRegex(OSError, "held directory moved"):
            held.verify()

    def test_no_late_refusal_when_each_file_already_checked_everything(self):
        # publish holds only the ancestors of its one target: it must never fail after the change landed.
        held = self.fake.held("root\\a", "root\\a\\b")
        held.verify_fd("root\\a\\b\\f")
        self.fake.checks.clear()
        held.__exit__(None, None, None)
        self.assertEqual(self.fake.checks, [])

    def test_a_refusal_in_the_body_is_not_replaced_at_close(self):
        self.fake.closed.clear()
        with self.assertRaisesRegex(ValueError, "body"):
            with self.fake.held("root\\a", "root\\s") as held:
                held.verify_fd("root\\a\\f")
                self.fake.moved["root\\s"] = self.fake.root
                raise ValueError("body")
        self.assertEqual(self.fake.closed, ["root\\s", "root\\a", "root"])


@unittest.skipUnless(WINDOWS, WINDOWS_ONLY)
class WindowsCaptureTests(TreeCase):
    def test_capture_is_linear_and_unchanged(self):
        dirs, files = 100, 400
        self.make({"d%03d/f%d.txt" % (i % dirs, i): b"%d" % (i % 90) for i in range(files)})
        capture.capture_tree(self.root)  # warm the file cache for both sides
        fast, now = timed(lambda: capture.capture_tree(self.root), 3)
        build_api = getattr(guard._api, "__wrapped__", guard._api)
        with mock.patch.object(guard.PathGuard, "verify_fd", reference_verify_fd), \
                mock.patch.object(guard, "_api", build_api):
            slow, before = timed(lambda: capture.capture_tree(self.root))
        self.assertEqual((now.identity, now.names, now.files, now.case_index, now.tree_digest),
                         (before.identity, before.names, before.files, before.case_index, before.tree_digest))
        self.assertEqual(len(now.files), files)
        with mock.patch.object(guard, "_final", wraps=guard._final) as final:
            capture.capture_tree(self.root)
        # One per pin, three per file (the file, its directory, the root), one per directory at close.
        self.assertEqual(final.call_count, (dirs + 1) + 3 * files + (dirs + 1))
        self.assertGreaterEqual(slow / fast, MIN_SPEEDUP, "%.3fs before, %.3fs now" % (slow, fast))

    def test_kernel32_is_loaded_once(self):
        self.make({"a/f": b"x", "b/f": b"y"})
        guard._api()
        with mock.patch.object(ctypes, "WinDLL", wraps=ctypes.WinDLL) as load:
            capture.capture_tree(self.root)
        self.assertEqual(load.call_count, 0)

    def test_both_captures_refuse_a_sibling_that_moved_before_close(self):
        self.make({"a/f": b"x", "b/f": b"y"})
        sibling = guard._normalized(os.path.join(self.root, "a"))
        for refusal, take in ((capture.CaptureRefused, capture.capture_tree),
                              (flight.WorkspaceCaptureRefused, flight.capture_workspace_snapshot)):
            seen = []
            real_final = guard._final

            def final(api, handle):
                path = real_final(api, handle)
                if path == sibling:
                    seen.append(path)
                    if len(seen) == 3:  # its pin, its own file, then the check at close
                        return path + "-moved"
                return path

            with self.subTest(take=take.__name__), mock.patch.object(guard, "_final", final):
                with self.assertRaises(refusal):
                    take(self.root)
                self.assertEqual(len(seen), 3)


class GitSkipTests(TreeCase):
    def names(self, host, **kwargs):
        with mock.patch.object(capture.os, "name", host):
            return capture.capture_tree(self.root, by_fd=False, **kwargs).names

    def test_every_spelling_of_git_is_left_out_on_windows(self):
        for spelling in (".git", ".GIT", ".Git", ".gIt"):
            with self.subTest(spelling=spelling):
                self.root = self.sub("case-" + str(sum(c.isupper() << i for i, c in enumerate(spelling))))
                self.make({spelling + "/config": b"[remote]", "a.txt": b"a", ".github/x": b"x",
                           "sub/.gitignore": b"y"}, self.root)
                kept = ("/.github/x", "/a.txt", "/sub/.gitignore")
                self.assertEqual(self.names("nt"), kept)
                if os.name == "nt":
                    self.assertEqual(capture.capture_tree(self.root).names, kept)
                # Without the exclusion nothing is hidden; elsewhere another spelling is another directory.
                self.assertIn("/%s/config" % spelling, self.names("nt", exclude=()))
                self.assertIn("/%s/config" % spelling, self.names("nt", exclude=("other",)))
                self.assertEqual("/%s/config" % spelling in self.names("posix"), spelling != ".git")

    def test_any_configured_spelling_of_git_covers_every_spelling_on_windows(self):
        top = self.root
        for spelling in (".git", ".GIT", ".Git"):
            self.root = os.path.join(top, "on-disk-%d" % sum(c.isupper() for c in spelling))
            self.make({spelling + "/config": b"[remote]", "a.txt": b"a", "Build/x": b"x"}, self.root)
            config = "/%s/config" % spelling
            for configured in ((".GIT",), (".git",), ("other", ".gIt")):
                with self.subTest(spelling=spelling, configured=configured):
                    self.assertEqual(self.names("nt", exclude=configured), ("/Build/x", "/a.txt"))
                    # Elsewhere an exclusion is one exact spelling.
                    self.assertEqual(config in self.names("posix", exclude=configured), spelling not in configured)
            for host in ("nt", "posix"):
                with self.subTest(spelling=spelling, host=host):
                    # An empty exclusion hides nothing, and only .git is matched in any spelling.
                    self.assertEqual(self.names(host, exclude=()), (config, "/Build/x", "/a.txt"))
                    self.assertIn("/Build/x", self.names(host, exclude=("build",)))


class DirectoryCapTests(TreeCase):
    def walks(self):
        return [False] + ([True] if capture._by_fd_supported() else [])

    def test_the_cap_is_exact_and_stops_before_the_next_handle(self):
        for i in range(12):
            os.makedirs(os.path.join(self.root, "e%02d" % i, "in"))
        self.make({"f": b"x"})
        for by_fd in self.walks():
            with self.subTest(by_fd=by_fd):
                full = capture.capture_tree(self.root, by_fd=by_fd, max_dirs=24)
                self.assertEqual(full.names, ("/f",))
                pinned = set()
                real_pin = guard.PathGuard.pin

                def pin(held, path):
                    pinned.add(path)
                    real_pin(held, path)

                with mock.patch.object(guard.PathGuard, "pin", pin):
                    with self.assertRaises(capture.CaptureRefused) as caught:
                        capture.capture_tree(self.root, by_fd=by_fd, max_dirs=5)
                    self.assertEqual(caught.exception.code, "too_many_dirs")
                    self.assertLessEqual(len(pinned), 6)  # the root and the five admitted
                with self.assertRaises(capture.CaptureRefused):
                    capture.capture_tree(self.root, by_fd=by_fd, max_dirs=23)

    def test_a_small_file_bound_does_not_shrink_the_directory_bound(self):
        self.make({"a/b/c/f": b"x"})
        for by_fd in self.walks():
            self.assertEqual(capture.capture_tree(self.root, by_fd=by_fd, max_files=1).names, ("/a/b/c/f",))
        self.assertEqual(capture.capture_tree.__kwdefaults__["max_dirs"], capture.MAX_DIRS)
        self.assertEqual(capture.MAX_DIRS, capture.MAX_FILES)
        self.assertEqual(publish.MAX_DIRS, capture.MAX_DIRS)

    def test_bad_bounds_are_refused(self):
        for bad in (-1, True, 1.0, None):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                capture.capture_tree(self.root, max_dirs=bad)


class PublishDirectoryCapTests(TreeCase):
    """A publish that would leave more directories than a capture accepts is refused before any write."""

    CAP = 8

    def setUp(self):
        super().setUp()
        for patch in (mock.patch.object(publish, "MAX_DIRS", self.CAP),
                      mock.patch.dict(capture.capture_tree.__kwdefaults__, max_dirs=self.CAP)):
            patch.start()
            self.addCleanup(patch.stop)

    def checkout(self, label, dirs, files=None):
        root = self.sub(label)
        for name in dirs:
            os.mkdir(os.path.join(root, name))
        return self.make(files or {}, root)

    def approved(self, root, changes):
        mount = overlay.Mount(capture.capture_tree(root, max_files=1))
        mount.main.commit(changes, 0)
        plan = publish.prepare_publish(mount, mount.main, root)
        return plan, publish.issue_approval(plan, approved=True)

    def test_one_directory_over_the_cap_is_refused_alike_with_nothing_written(self):
        full = ["e%d" % i for i in range(self.CAP)]
        cases = (("full", full, "/new/f"), ("nested", full[1:], "/new/in/f"), ("held", full, "/e0/in/f"))
        for platform in ("nt", "posix"):
            for label, dirs, name in cases:
                with self.subTest(platform=platform, case=label):
                    root = self.checkout("%s-%s" % (platform, label), dirs)
                    plan, token = self.approved(root, {name: b"x"})
                    before = tree_bytes(root)
                    with mock.patch.object(publish, "_publish_by_path", wraps=publish._publish_by_path) as by_path, \
                            mock.patch.object(publish, "_publish_by_fd", wraps=publish._publish_by_fd) as by_fd:
                        self.assertEqual(outcome(publish.materialize, plan, token, platform=platform),
                                         ("PublishRefused", "too_many_dirs"))
                    self.assertEqual((by_path.call_count, by_fd.call_count), (0, 0))
                    self.assertEqual(tree_bytes(root), before)
                    self.assertEqual(capture.capture_tree(root).tree_digest, plan.base_digest)

    def test_a_publish_that_ends_at_the_cap_lands_and_is_captured_again(self):
        full = ["e%d" % i for i in range(self.CAP)]
        cases = (("room", full[1:], {}, {"/new/f": b"x"}), ("empty", full, {}, {"/e0/f": b"x"}),
                 ("top", full, {}, {"/f": b"x"}), ("modify", full, {"e0/f": b"old"}, {"/e0/f": b"x"}),
                 ("delete", full, {"e0/f": b"old"}, {"/e0/f": None}))
        for platform in ["nt"] + (["posix"] if publish._by_fd_supported() else []):
            for label, dirs, files, changes in cases:
                with self.subTest(platform=platform, case=label):
                    root = self.checkout("%s-%s" % (platform, label), dirs, files)
                    plan, token = self.approved(root, changes)
                    self.assertTrue(publish.materialize(plan, token, platform=platform).verified)
                    again = capture.capture_tree(root)
                    self.assertEqual((again.tree_digest, len(again.dirs)), (plan.target_digest, self.CAP))

    def test_directories_made_after_the_capture_are_counted(self):
        for platform in ("nt", "posix"):
            with self.subTest(platform=platform):
                root = self.checkout(platform, ["e0"])
                plan, token = self.approved(root, {"/new/f": b"x"})
                for i in range(1, self.CAP):
                    os.mkdir(os.path.join(root, "e%d" % i))
                self.assertEqual(outcome(publish.materialize, plan, token, platform=platform),
                                 ("PublishRefused", "too_many_dirs"))
                self.assertFalse(os.path.lexists(os.path.join(root, "new")))


class CaseRenameTests(unittest.TestCase):
    def commit(self, base, batches, reference=False):
        """Each batch's outcome: the new digest, or the exact refusal."""
        branch = overlay.Mount(base).main
        out = []
        check = reference_check_place if reference else overlay._check_place
        with mock.patch.object(overlay, "_check_place", check):
            for batch in batches:
                try:
                    branch.commit(batch, branch.generation)
                    out.append(branch.view().tree_digest())
                except (overlay.VfsError, names.NameRefused) as exc:
                    out.append((type(exc), exc.code, str(exc)))
        return out

    def test_case_only_directory_rename_is_linear_and_unchanged(self):
        count = 2000
        base = capture.snapshot_from_files({"/Top/Dir/f%04d" % i: b"%d" % i for i in range(count)})
        batch = {"/Top/Dir/f%04d" % i: None for i in range(count)}
        batch.update({"/top/dir/f%04d" % i: b"%d" % i for i in range(count)})
        with mock.patch.object(overlay.View, "has_files_under", autospec=True,
                               side_effect=overlay.View.has_files_under) as scans:
            self.commit(base, [batch])
        scanned = [call.args[1] for call in scans.call_args_list]
        self.assertEqual((scanned.count("/Top"), scanned.count("/Top/Dir")), (1, 1))
        fast, now = timed(lambda: self.commit(base, [batch]), 3)
        slow, before = timed(lambda: self.commit(base, [batch], reference=True))
        self.assertEqual(now, before)
        renamed = capture.snapshot_from_files({"/top/dir/f%04d" % i: b"%d" % i for i in range(count)})
        self.assertEqual(now, [renamed.tree_digest])
        self.assertGreaterEqual(slow / fast, MIN_SPEEDUP, "%.3fs before, %.3fs now" % (slow, fast))

    def test_a_spelling_proven_absent_is_still_refused_once_replaced(self):
        base = capture.snapshot_from_files({"/Dir/a": b"a", "/Dir/b": b"b"})
        partial = {"/Dir/a": None, "/dir/a": b"a"}
        mixed = {"/Dir/a": None, "/Dir/b": None, "/dir/a": b"a", "/Dir/c": b"c"}
        for batch in (partial, mixed):
            now = self.commit(base, [batch])
            self.assertEqual(now[0][:2], (names.NameRefused, "case_conflict"))
            self.assertEqual(now, self.commit(base, [batch], reference=True))

    def test_random_batches_match_the_former_check_exactly(self):
        rng = random.Random(238)
        pool = ["/%s/%s" % (d, f) for d in ("Dir", "dir", "DIR", "Dir/Sub", "dir/sub", "dir/Sub")
                for f in ("a", "A", "b")] + ["/Dir", "/dir", "/x", "/X"]
        kinds = set()
        for _ in range(400):
            files = {"/Dir/a": b"1", "/Dir/Sub/b": b"2", "/x": b"3"}
            batches = [{name: rng.choice((None, None, b"n")) for name in rng.sample(pool, rng.randint(1, 5))}
                       for _ in range(3)]
            batches.insert(0, {name: None for name in files if rng.random() < 0.8})
            base = capture.snapshot_from_files(files)
            now = self.commit(base, batches)
            self.assertEqual(now, self.commit(base, batches, reference=True), batches)
            kinds.update(item[1] if type(item) is tuple else "landed" for item in now)
        self.assertLessEqual({"landed", "case_conflict", "not_found", "not_a_directory"}, kinds)


if __name__ == "__main__":
    unittest.main()
