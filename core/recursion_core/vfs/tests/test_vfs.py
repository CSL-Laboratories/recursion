"""Names, capture, overlay and the fast-path verbs, on real folders and in memory."""

import dataclasses
import os
import re
import subprocess
import sys
import threading
import time
import unittest
from types import MappingProxyType
from unittest import mock

from recursion_core.vfs import capture, classify, names, ops, overlay
from recursion_core.vfs.capture import CaptureRefused
from recursion_core.vfs.names import NameRefused
from recursion_core.vfs.overlay import StaleGeneration, VfsError
from recursion_core.vfs.tests.support import POSIX_ONLY, TreeCase, outcome, write

FREE_THREADED_RUN = sys._xoptions.get("gil") == "0"


def mount_of(files):
    return overlay.Mount(capture.snapshot_from_files(files))


def plan_for(verb, **over):
    plan = {"verb": verb, "executable": "none", "native_code": False, "needs_gpu": False, "memory_mib": 64,
            "network": "none", "privileged": False, "escape": False, "scan_bytes": 1024, "files": 1}
    plan.update(over)
    return plan


class NamesTests(unittest.TestCase):
    REFUSED = {
        "/a/../b": "traversal", "/a/./b": "traversal", "/..": "traversal", "/.": "traversal",
        "/a/..": "traversal",
        "//server/share/x": "unc", "\\\\server\\share\\x": "unc", "/a\\b": "backslash",
        "C:/x": "relative", "C:x": "relative", "a/b": "relative", "/C:/x": "colon",
        "/file.txt::$DATA": "ads_stream", "/name::stream": "ads_stream", "/d/name::stream:$DATA": "ads_stream",
        "/name:stream": "colon", "/d/a:b": "colon",
        "/CON": "device", "/con.txt": "device", "/dir/Lpt9.log": "device", "/COM1": "device", "/nul": "device",
        "/aux.tar.gz": "device", "/CONIN$": "device", "/prn ": "device", "/d/com5.x/y": "device",
        "/a./b": "trailing", "/a ": "trailing", "/x/y.": "trailing", "/x/y...": "trailing",
        "/a\x00b": "control", "/a\nb": "control", "/a\x7fb": "control", "/caf\xe9": "control",
        "/a\tb": "control",
        "/a<b": "forbidden", "/a>b": "forbidden", '/a"b': "forbidden",
        "/a|b": "forbidden", "/a?b": "forbidden", "/a*b": "forbidden",
        "/" + "a" * 256: "component_length",
        "/" + "/".join(["d"] * 129): "depth",
        "/" + "/".join(["a" * 255] * 16) + "b": "length",
        "": "empty", "/a//b": "empty_component", "/a/": "empty_component", "///a": "empty_component",
    }
    ACCEPTED = ("/", "/a/b.txt", "/COM10", "/CONSOLE", "/LPT", "/a.b/c-d_e", "/.git", "/.hidden/x", "/a b/c",
                "/" + "a" * 255, "/" + "/".join(["d"] * 128), "/" + "/".join(["a" * 255] * 16), "/..a", "/a..b")

    def test_vfs_names_refusals(self):
        for name, code in self.REFUSED.items():
            with self.subTest(name=name[:40]):
                with self.assertRaises(NameRefused) as ctx:
                    names.canonical(name)
                self.assertEqual(ctx.exception.code, code)
        for name in self.ACCEPTED:
            with self.subTest(accepted=name[:40]):
                self.assertEqual(names.canonical(name), name)
        self.assertEqual(len("/" + "/".join(["a" * 255] * 16)), names.MAX_NAME_CHARS)

        class Sly(str):
            pass

        for value in (b"/a", Sly("/a"), None, 1, ["/a"]):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(NameRefused) as ctx:
                    names.canonical(value)
                self.assertEqual(ctx.exception.code, "type")
        for component, code in (("..", "traversal"), ("x::y", "ads_stream"), ("x:y", "colon"), ("NUL.txt", "device"),
                                ("a.", "trailing"), ("a/b", "empty_component"), ("a\\b", "backslash")):
            with self.subTest(component=component):
                with self.assertRaises(NameRefused) as ctx:
                    names.check_component(component)
                self.assertEqual(ctx.exception.code, code)
        # Case conflicts, in a list of names and within a branch.
        for group in (["/README.md", "/readme.md"], ["/Dir/a", "/dir/b"], ["/a/B/c", "/a/b"]):
            with self.subTest(group=group):
                with self.assertRaises(NameRefused) as ctx:
                    names.check_case_unique(group)
                self.assertEqual(ctx.exception.code, "case_conflict")
        names.check_case_unique(["/a", "/b", "/a/b"])
        mount = mount_of({"/README.md": b"r", "/Src/a.py": b"a"})
        branch = mount.main
        for name in ("/readme.md", "/src/b.py", "/SRC"):
            with self.subTest(branch_name=name):
                with self.assertRaises(NameRefused) as ctx:
                    branch.commit({name: b"x"}, branch.generation)
                self.assertEqual(ctx.exception.code, "case_conflict")
        gen = branch.commit({"/New.txt": b"1"}, branch.generation)
        with self.assertRaises(NameRefused) as ctx:
            branch.commit({"/new.TXT": b"2"}, gen)
        self.assertEqual(ctx.exception.code, "case_conflict")
        # Removing one spelling in the same batch frees the other, and the batch lands whole.
        gen = branch.commit({"/README.md": None, "/readme.md": b"lower"}, gen)
        self.assertEqual(ops.cat(branch, "/readme.md"), b"lower")
        self.assertEqual(gen, 2)
        with self.assertRaises(VfsError) as ctx:
            branch.commit({"/readme.md/x": b"x"}, gen)
        self.assertEqual(ctx.exception.code, "not_a_directory")
        with self.assertRaises(VfsError) as ctx:
            branch.commit({"/Src": b"x"}, gen)
        self.assertEqual(ctx.exception.code, "is_a_directory")


class CaptureTests(TreeCase):
    def walks(self):
        return (False, True) if capture._by_fd_supported() else (False,)

    def test_vfs_capture_refuses_links(self):
        outside = self.make({"outside/secret.txt": b"secret"})
        outside = os.path.join(outside, "outside")
        kinds = []
        if os.name == "nt":
            kinds.append("junction")
        kinds += ["file_link", "dir_link"]
        made = 0
        for kind in kinds:
            checkout = self.sub("checkout-" + kind)
            write(checkout, "src/main.py", b"print(1)\n")
            for by_fd in self.walks():
                self.assertEqual(capture.capture_tree(checkout, by_fd=by_fd).names, ("/src/main.py",))
            link = os.path.join(checkout, "src", kind)
            try:
                if kind == "junction":
                    import _winapi
                    _winapi.CreateJunction(outside, link)
                elif kind == "file_link":
                    os.symlink(os.path.join(outside, "secret.txt"), link)
                else:
                    os.symlink(outside, link, target_is_directory=True)
            except (OSError, NotImplementedError, ImportError):
                continue  # Windows without the symlink privilege: the junction stands for links there.
            self.links.append(link)
            made += 1
            for by_fd in self.walks():
                with self.subTest(kind=kind, by_fd=by_fd):
                    try:
                        captured = capture.capture_tree(checkout, by_fd=by_fd)
                    except CaptureRefused:
                        captured = None
                    leaked = captured is not None and any(b.data == b"secret" for b in captured.files.values())
                    self.assertFalse(leaked, "capture returned content from outside the root")
                    self.assertIsNone(captured, "a linked entry must be refused")
                if kind != "file_link":
                    with self.subTest(root=kind, by_fd=by_fd):
                        try:
                            captured = capture.capture_tree(link, by_fd=by_fd)
                        except CaptureRefused:
                            captured = None
                        leaked = captured is not None and any(b.data == b"secret" for b in captured.files.values())
                        self.assertFalse(leaked, "capture followed a linked root to outside content")
                        self.assertIsNone(captured, "a linked root must be refused")
        self.assertGreater(made, 0, "no link of any kind could be made on this host")

    @unittest.skipIf(os.name == "nt", POSIX_ONLY)
    def test_vfs_capture_refuses_fifo_and_hardlink(self):
        self.make({"a.txt": b"a"})
        os.mkfifo(os.path.join(self.root, "pipe"), 0o600)
        for by_fd in self.walks():
            with self.subTest(by_fd=by_fd):
                with self.assertRaises(CaptureRefused) as ctx:
                    capture.capture_tree(self.root, by_fd=by_fd)
                self.assertEqual(ctx.exception.code, "special")
        os.unlink(os.path.join(self.root, "pipe"))
        os.link(os.path.join(self.root, "a.txt"), os.path.join(self.root, "b.txt"))
        for by_fd in self.walks():
            with self.subTest(by_fd=by_fd):
                with self.assertRaises(CaptureRefused) as ctx:
                    capture.capture_tree(self.root, by_fd=by_fd)
                self.assertEqual(ctx.exception.code, "hardlink")

    @unittest.skipIf(os.name == "nt" or sys.platform == "darwin", "a case-sensitive file system only")
    def test_vfs_capture_refuses_case_conflicts(self):
        self.make({"README.md": b"a", "readme.md": b"b"})
        with self.assertRaises(CaptureRefused) as ctx:
            capture.capture_tree(self.root)
        self.assertEqual((ctx.exception.code, ctx.exception.name_code), ("case_conflict", "case_conflict"))

    def test_vfs_capture_refuses_bad_names_and_bounds(self):
        self.make({"ok.txt": b"x" * 10})
        self.make({"trail./x": b"y"} if os.name != "nt" else {"ok2.txt": b"y"})
        if os.name != "nt":
            with self.assertRaises(CaptureRefused) as ctx:
                capture.capture_tree(self.root)
            self.assertEqual((ctx.exception.code, ctx.exception.name_code), ("name", "trailing"))
            os.unlink(os.path.join(self.root, "trail.", "x"))
            os.rmdir(os.path.join(self.root, "trail."))
        for kwargs, code in (({"max_files": 0}, "too_many_files"), ({"max_file_bytes": 9}, "file_too_large"),
                             ({"max_total_bytes": 9}, "too_large")):
            with self.subTest(**kwargs):
                with self.assertRaises(CaptureRefused) as ctx:
                    capture.capture_tree(self.root, **kwargs)
                self.assertEqual(ctx.exception.code, code)
        with self.assertRaises(CaptureRefused) as ctx:
            capture.capture_tree(os.path.join(self.root, "ok.txt"))
        self.assertEqual(ctx.exception.code, "not_directory")
        with self.assertRaises(CaptureRefused):
            capture.capture_tree("relative/path")

    def test_vfs_capture_excludes_git_and_interns(self):
        self.make({".git/HEAD": b"ref", "a.txt": b"same", "b/c.txt": b"same", "d.txt": b"other"})
        base = capture.capture_tree(self.root)
        self.assertEqual(base.names, ("/a.txt", "/b/c.txt", "/d.txt"))
        self.assertIs(base.files["/a.txt"], base.files["/b/c.txt"])
        self.assertEqual(base.files["/d.txt"].sha256, capture.make_blob(b"other").sha256)
        self.assertEqual(capture.capture_tree(self.root, exclude=()).names[0], "/.git/HEAD")

    @unittest.skipIf(os.name == "nt", POSIX_ONLY)
    def test_vfs_capture_bounds_open_dir_descriptors(self):
        self.make({"d%03d/f.txt" % i: b"x" for i in range(90)})
        open_dirs = 0
        peak_dirs = 0
        real_open = os.open
        real_close = os.close
        tracked = set()

        def count_open(path, flags, *args, **kwargs):
            nonlocal open_dirs, peak_dirs
            fd = real_open(path, flags, *args, **kwargs)
            if flags & getattr(os, "O_DIRECTORY", 0):
                tracked.add(fd)
                open_dirs += 1
                peak_dirs = max(peak_dirs, open_dirs)
            return fd

        def count_close(fd):
            nonlocal open_dirs
            if fd in tracked:
                tracked.remove(fd)
                open_dirs -= 1
            return real_close(fd)

        with mock.patch.object(capture.os, "open", count_open), mock.patch.object(capture.os, "close", count_close):
            snap = capture.capture_tree(self.root, by_fd=True)
        self.assertEqual(len(snap.files), 90)
        self.assertEqual(open_dirs, 0)
        self.assertLessEqual(peak_dirs, 4)

    def test_vfs_base_readonly(self):
        self.make({"README.md": b"hello\n", "src/a.py": b"a = 1\n"})
        base = capture.capture_tree(self.root)
        memory = capture.snapshot_from_files({"/x": b"x"})
        for snapshot in (base, memory):
            files = snapshot.files
            self.assertIs(type(files), MappingProxyType)
            name = snapshot.names[0]
            with self.assertRaises(TypeError):
                files[name] = capture.make_blob(b"changed")
            with self.assertRaises(TypeError):
                files["/new"] = capture.make_blob(b"new")
            with self.assertRaises(TypeError):
                del files[name]
            with self.assertRaises(TypeError):
                snapshot.case_index["/new"] = "/new"
            for attr in ("pop", "clear", "update", "setdefault", "popitem"):
                self.assertFalse(hasattr(files, attr), attr)
            with self.assertRaises(dataclasses.FrozenInstanceError):
                snapshot.root = "/elsewhere"
            with self.assertRaises(dataclasses.FrozenInstanceError):
                files[name].data = b"changed"
            self.assertIs(type(snapshot.names), tuple)
        before = dict(base.files)
        mount = overlay.Mount(base)
        mount.main.commit({"/README.md": b"changed\n", "/new.txt": b"n", "/src/a.py": None}, 0)
        self.assertEqual(dict(base.files), before)
        self.assertEqual(base.files["/README.md"].data, b"hello\n")


class OverlayTests(unittest.TestCase):
    def test_vfs_whiteout_ends_lookup(self):
        mount = mount_of({"/a.txt": b"A", "/d/x": b"X", "/d/y": b"Y"})
        branch = mount.fork(mount.main)
        gen = branch.commit({"/a.txt": None, "/d/x": None}, 0)
        self.assertIsNone(branch.view().lookup("/a.txt"))
        for verb in (lambda: ops.cat(branch, "/a.txt"), lambda: ops.stat(branch, "/a.txt")):
            with self.assertRaises(VfsError) as ctx:
                verb()
            self.assertEqual(ctx.exception.code, "not_found")
        self.assertEqual(ops.ls(branch), (("d", "dir"),))
        self.assertEqual(ops.ls(branch, "/d"), (("y", "file"),))
        self.assertEqual(ops.search(branch, "A").matches, ())
        self.assertEqual(ops.glob(branch, "/*.txt"), ())
        self.assertIs(overlay.avl_get(branch.head.root, "/a.txt"), overlay.WHITEOUT)
        # The base and the other branch still hold the file.
        self.assertEqual(mount.base.files["/a.txt"].data, b"A")
        self.assertEqual(ops.cat(mount.main, "/a.txt"), b"A")
        # Removing the last file of a directory removes the directory.
        gen = branch.commit({"/d/y": None}, gen)
        self.assertEqual(ops.ls(branch), ())
        with self.assertRaises(VfsError):
            ops.stat(branch, "/d")
        with self.assertRaises(VfsError) as ctx:
            branch.commit({"/a.txt": None}, gen)
        self.assertEqual(ctx.exception.code, "not_found")
        gen = branch.commit({"/a.txt": b"again"}, gen)
        self.assertEqual(ops.cat(branch, "/a.txt"), b"again")

    def test_vfs_fork_isolation_16_threads(self):
        if FREE_THREADED_RUN:
            self.assertIs(sys._is_gil_enabled(), False)
        mount = mount_of({"/shared.txt": b"base", "/keep.txt": b"keep"})
        main = mount.main
        rounds = 40
        barrier = threading.Barrier(16)
        forks = [None] * 16
        errors = []

        def writer(index):
            try:
                barrier.wait()
                fork = mount.fork(main)
                forks[index] = fork
                barrier.wait()
                for k in range(rounds):
                    gen = fork.generation
                    fork.commit({"/shared.txt": b"t%d-%d" % (index, k), "/own/%d.txt" % index: b"%d:%d" % (index, k)},
                                gen)
            except BaseException as exc:  # noqa: B902 - every failure is reported below
                errors.append((index, repr(exc)))

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(len({fork.id for fork in forks}), 16)
        differences = 0
        for index, fork in enumerate(forks):
            view = fork.view()
            differences += view.generation != rounds
            differences += ops.cat(view, "/shared.txt") != b"t%d-%d" % (index, rounds - 1)
            differences += ops.ls(view, "/own") != (("%d.txt" % index, "file"),)
            differences += ops.cat(view, "/keep.txt") != b"keep"
        differences += main.generation != 0
        differences += ops.cat(main, "/shared.txt") != b"base"
        differences += ops.ls(main) != (("keep.txt", "file"), ("shared.txt", "file"))
        self.assertEqual(differences, 0)
        # Compare-and-swap on one branch from 16 threads: no update is lost and none lands twice.
        shared = mount.fork(main)
        landed = []
        stale = []
        barrier = threading.Barrier(16)

        def racer(index):
            barrier.wait()
            for _ in range(20):
                gen = shared.generation
                try:
                    shared.commit({"/race/%d-%d.txt" % (index, gen): b"x"}, gen)
                    landed.append(index)
                except StaleGeneration:
                    stale.append(index)

        threads = [threading.Thread(target=racer, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(landed) + len(stale), 16 * 20)
        self.assertEqual(shared.generation, len(landed))
        self.assertEqual(len(ops.ls(shared, "/race")), len(landed))
        self.assertEqual(main.generation, 0)

    def test_vfs_fork_is_constant_time_and_shares_the_root(self):
        mount = mount_of({"/f%05d" % i: b"%d" % i for i in range(2000)})
        branch = mount.main
        branch.commit({"/o%05d" % i: b"o" for i in range(2000)}, 0)
        child = mount.fork(branch)
        self.assertIs(child.head.root, branch.head.root)
        self.assertIsNot(child._cell, branch._cell)
        self.assertIs(child.mount.base, branch.mount.base)
        self.assertLessEqual(overlay.avl_height(branch.head.root), 16)
        child.commit({"/o00000": None}, 0)
        self.assertEqual(ops.cat(branch, "/o00000"), b"o")

    def test_vfs_avl_is_persistent(self):
        root = None
        roots = []
        for i in range(300):
            root = overlay.avl_insert(root, "/k%03d" % ((i * 37) % 300), i)
            roots.append(root)
        self.assertEqual([k for k, _ in overlay.avl_items(root)], sorted("/k%03d" % i for i in range(300)))
        self.assertEqual(len(list(overlay.avl_items(roots[9]))), 10)
        self.assertEqual([k for k, _ in overlay.avl_items(root, "/k010", "/k013")], ["/k010", "/k011", "/k012"])
        self.assertLessEqual(overlay.avl_height(root), 12)


class PatchTests(unittest.TestCase):
    LINES = b"".join(b"l%d\n" % i for i in range(1, 11))

    def setUp(self):
        self.mount = mount_of({"/f.txt": self.LINES, "/g.txt": b"g1\ng2\n", "/old.txt": b"bye\n"})

    def test_vfs_patch_exact_position(self):
        good = b"--- a/f.txt\n+++ b/f.txt\n@@ -4,3 +4,3 @@\n l4\n-l5\n+L5\n l6\n"
        branch = self.mount.fork(self.mount.main)
        self.assertEqual(outcome(ops.apply_patch, branch, good, expected_generation=0), ("returned", None))
        branch = self.mount.fork(self.mount.main)
        result = ops.apply_patch(branch, good, expected_generation=0)
        self.assertEqual((result.generation, result.files), (1, (("/f.txt", "modify"),)))
        self.assertEqual(ops.cat(branch, "/f.txt"), self.LINES.replace(b"l5\n", b"L5\n"))
        for header in (b"@@ -5,3 +5,3 @@", b"@@ -3,3 +3,3 @@", b"@@ -4,3 +5,3 @@", b"@@ -4,3 +3,3 @@"):
            with self.subTest(header=header):
                fork = self.mount.fork(self.mount.main)
                with self.assertRaises(VfsError) as ctx:
                    ops.apply_patch(fork, good.replace(b"@@ -4,3 +4,3 @@", header), expected_generation=0)
                self.assertEqual(ctx.exception.code, "context_mismatch")
                self.assertEqual((fork.generation, ops.cat(fork, "/f.txt")), (0, self.LINES))
        # Several hunks and files, an add and a removal, all in one commit.
        multi = (b"--- a/f.txt\n+++ b/f.txt\n@@ -1,2 +1,2 @@\n-l1\n+L1\n l2\n@@ -9,2 +9,3 @@\n l9\n l10\n+l11\n"
                 b"--- /dev/null\n+++ b/new/n.txt\n@@ -0,0 +1,1 @@\n+fresh\n"
                 b"--- a/old.txt\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-bye\n"
                 b"--- a/g.txt\n+++ b/g.txt\n@@ -2,1 +2,1 @@\n-g2\n+g2 no newline\n\\ No newline at end of file\n")
        fork = self.mount.fork(self.mount.main)
        result = ops.apply_patch(fork, multi, expected_generation=0)
        self.assertEqual(result.generation, 1)
        self.assertEqual(result.files, (("/f.txt", "modify"), ("/g.txt", "modify"), ("/new/n.txt", "add"),
                                        ("/old.txt", "delete")))
        self.assertEqual(ops.cat(fork, "/f.txt"), b"L1\n" + self.LINES[3:] + b"l11\n")
        self.assertEqual(ops.cat(fork, "/new/n.txt"), b"fresh\n")
        self.assertEqual(ops.cat(fork, "/g.txt"), b"g1\ng2 no newline")
        with self.assertRaises(VfsError):
            ops.cat(fork, "/old.txt")
        # One bad hunk anywhere refuses the whole batch.
        broken = multi.replace(b"@@ -9,2 +9,3 @@", b"@@ -8,2 +8,3 @@")
        fork = self.mount.fork(self.mount.main)
        with self.assertRaises(VfsError) as ctx:
            ops.apply_patch(fork, broken, expected_generation=0)
        self.assertEqual(ctx.exception.code, "context_mismatch")
        self.assertEqual(fork.generation, 0)
        self.assertEqual(sorted(name for name, _ in fork.view().items()), ["/f.txt", "/g.txt", "/old.txt"])
        for bad, code in ((b"not a patch\n", "bad_patch"), (b"--- a/f.txt\n+++ b/f.txt\n", "bad_patch"),
                          (b"--- a/f.txt\n+++ b/f.txt\n@@ -1,2 +1,2 @@\n-l1\n", "bad_patch"),
                          (b"--- a/../x\n+++ b/../x\n@@ -1 +1 @@\n-a\n+b\n", "bad_patch"),
                          (b"--- a/f.txt\n+++ b/g.txt\n@@ -1 +1 @@\n-l1\n+x\n", "rename_unsupported"),
                          (b"--- /dev/null\n+++ b/f.txt\n@@ -0,0 +1 @@\n+x\n", "exists"),
                          (b"--- a/none.txt\n+++ b/none.txt\n@@ -1 +1 @@\n-a\n+b\n", "not_found")):
            with self.subTest(bad=bad[:30]):
                with self.assertRaises(VfsError) as ctx:
                    ops.apply_patch(self.mount.fork(self.mount.main), bad, expected_generation=0)
                self.assertEqual(ctx.exception.code, code)

    def test_vfs_patch_stale_generation_refused(self):
        branch = self.mount.fork(self.mount.main)
        patch = b"--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-l1\n+X\n--- a/g.txt\n+++ b/g.txt\n@@ -1 +1 @@\n-g1\n+Y\n"
        branch.commit({"/other.txt": b"moved on"}, 0)
        with self.assertRaises(StaleGeneration) as ctx:
            ops.apply_patch(branch, patch, expected_generation=0)
        self.assertEqual((ctx.exception.code, ctx.exception.expected, ctx.exception.actual),
                         ("stale_generation", 0, 1))
        self.assertEqual((branch.generation, ops.cat(branch, "/f.txt"), ops.cat(branch, "/g.txt")),
                         (1, self.LINES, b"g1\ng2\n"))
        with self.assertRaises(StaleGeneration):
            branch.commit({"/f.txt": b"x", "/g.txt": b"y"}, 0)
        self.assertEqual(ops.cat(branch, "/f.txt"), self.LINES)
        for bad in (True, -1, 1.0, "1", None):
            with self.subTest(bad=bad):
                with self.assertRaises(VfsError) as ctx:
                    ops.apply_patch(branch, patch, expected_generation=bad)
                self.assertEqual(ctx.exception.code, "bad_generation")
        # A concurrent writer between the patch's read and its commit: the commit's own CAS refuses it.
        real_commit = branch.commit

        def racing_commit(changes, expected):
            real_commit({"/race.txt": b"first"}, expected)
            return real_commit(changes, expected)

        with mock.patch.object(branch, "commit", racing_commit):
            with self.assertRaises(StaleGeneration):
                ops.apply_patch(branch, patch, expected_generation=1)
        self.assertEqual((branch.generation, ops.cat(branch, "/f.txt")), (2, self.LINES))
        self.assertEqual(ops.apply_patch(branch, patch, expected_generation=2).generation, 3)


class VerbTests(TreeCase):
    def test_vfs_no_host_fallback(self):
        self.make({"a.txt": b"captured\n", "src/m.py": b"m\n"})
        mount = overlay.Mount(capture.capture_tree(self.root))
        branch = mount.fork(mount.main)
        write(self.root, "b.txt", b"host only needle\n")
        write(self.root, "a.txt", b"changed on host needle\n")
        write(self.root, "c/d.txt", b"host dir needle\n")
        write(self.root, "src/n.py", b"needle\n")
        for name in ("/b.txt", "/c/d.txt", "/src/n.py"):
            with self.subTest(name=name):
                for verb in (ops.cat, ops.stat):
                    with self.assertRaises(VfsError) as ctx:
                        verb(branch, name)
                    self.assertEqual(ctx.exception.code, "not_found")
        with self.assertRaises(VfsError):
            ops.ls(branch, "/c")
        self.assertEqual(ops.cat(branch, "/a.txt"), b"captured\n")
        self.assertEqual(ops.ls(branch), (("a.txt", "file"), ("src", "dir")))
        self.assertEqual(ops.ls(branch, "/src"), (("m.py", "file"),))
        self.assertEqual(ops.glob(branch, "/**/*"), ("/a.txt", "/src/m.py"))
        self.assertEqual(ops.search(branch, "needle").matches, ())
        branch.commit({"/a.txt": None}, 0)
        with self.assertRaises(VfsError) as ctx:
            ops.cat(branch, "/a.txt")
        self.assertEqual(ctx.exception.code, "not_found")

    def test_vfs_verbs_read_the_view(self):
        mount = mount_of({"/README.md": b"# t\n", "/src/a.py": b"import os\n", "/src/sub/b.py": b"x\n",
                          "/docs/c.md": b"c\n"})
        branch = mount.main
        self.assertEqual(ops.ls(branch), (("README.md", "file"), ("docs", "dir"), ("src", "dir")))
        self.assertEqual(ops.ls(branch, "/src"), (("a.py", "file"), ("sub", "dir")))
        with self.assertRaises(VfsError) as ctx:
            ops.ls(branch, "/README.md")
        self.assertEqual(ctx.exception.code, "not_a_directory")
        self.assertEqual(ops.stat(branch, "/src/a.py").size, 10)
        self.assertEqual(ops.stat(branch, "/").kind, "dir")
        self.assertEqual(ops.glob(branch, "/**/*.py"), ("/src/a.py", "/src/sub/b.py"))
        self.assertEqual(ops.glob(branch, "/src/*.py"), ("/src/a.py",))
        self.assertEqual(ops.glob(branch, "/*/[a-c].??"), ("/docs/c.md", "/src/a.py"))
        self.assertEqual(ops.glob(branch, "/**"), ("/README.md", "/docs/c.md", "/src/a.py", "/src/sub/b.py"))
        self.assertEqual(ops.glob(branch, "/src/**/b.py"), ("/src/sub/b.py",))
        self.assertEqual(ops.glob(branch, "/[!R]*"), ())
        with self.assertRaises(VfsError) as ctx:
            ops.cat(branch, "/README.md", max_bytes=3)
        self.assertEqual(ctx.exception.code, "too_large")
        for bad in ("src/*.py", "/a/../b", "/x\\y", "/[a"):
            with self.subTest(glob=bad):
                with self.assertRaises(VfsError):
                    ops.glob(branch, bad)

    def test_vfs_search_bounds(self):
        mib = ops.SEARCH_MAX_BYTES
        exact = mount_of({"/a.txt": b"x" * (mib - 10) + b"\nneedle\n!!", "/b.txt": b""})
        result = ops.search(exact.main, "needle")
        self.assertEqual((result.bytes_scanned, len(result.matches)), (mib, 1))
        self.assertEqual(result.matches[0], ops.Match("/a.txt", 2, "needle"))
        over = mount_of({"/a.txt": b"x" * (mib - 10) + b"\nneedle\n!!", "/b.txt": b"y"})
        with self.assertRaises(VfsError) as ctx:
            ops.search(over.main, "needle")
        self.assertEqual(ctx.exception.code, "byte_budget")
        with self.assertRaises(VfsError) as ctx:
            ops.search(mount_of({"/big": b"z" * (mib + 1)}).main, "z", prefix="/big")
        self.assertEqual(ctx.exception.code, "byte_budget")
        with self.assertRaises(VfsError) as ctx:
            ops.search(exact.main, "needle", max_bytes=mib - 1)
        self.assertEqual(ctx.exception.code, "byte_budget")
        for bound in ({"max_bytes": mib + 1}, {"max_files": ops.SEARCH_MAX_FILES + 1}, {"max_bytes": True}):
            with self.subTest(bound=bound):
                with self.assertRaises(VfsError) as ctx:
                    ops.search(exact.main, "needle", **bound)
                self.assertEqual(ctx.exception.code, "bad_bound")
        many = mount_of({"/f/%05d" % i: b"" for i in range(ops.SEARCH_MAX_FILES + 1)})
        with self.assertRaises(VfsError) as ctx:
            ops.search(many.main, "x")
        self.assertEqual(ctx.exception.code, "file_budget")
        many.main.commit({"/f/00000": None}, 0)
        self.assertEqual(ops.search(many.main, "x").files_scanned, ops.SEARCH_MAX_FILES)
        # Pattern bounds and refused syntax.
        self.assertEqual(len(ops.compile_pattern("a" * 128).kinds), 129)
        for bad, code in (("a" * 129, "bad_pattern"), ("", "bad_pattern"), ("caf\xe9", "bad_pattern"),
                          ("(a)\\1", "bad_pattern"), ("(?=a)", "bad_pattern"), ("(?<n>a)", "bad_pattern"),
                          ("a*?", "bad_pattern"), ("a++", "bad_pattern"), ("a{256}", "bad_pattern"),
                          ("a{3,2}", "bad_pattern"), ("(a", "bad_pattern"), ("a)", "bad_pattern"),
                          ("*a", "bad_pattern"),
                          ("[a", "bad_pattern"), ("\\", "bad_pattern"), ("\\b", "bad_pattern"), ("^*", "bad_pattern"),
                          ("(a{255}){255}", "pattern_too_complex"), ("((a{100}){100})", "pattern_too_complex")):
            with self.subTest(pattern=bad[:20]):
                with self.assertRaises(VfsError) as ctx:
                    ops.compile_pattern(bad)
                self.assertEqual(ctx.exception.code, code)
        # Linear time: patterns that make a backtracking engine take exponential time finish at once.
        line = b"a" * 200000
        hostile = mount_of({"/h": line + b"\n" + line})
        for pattern in ("(a*)*b", "(a|a)*c", "(a|aa)+$X", "(.*a){20}b", "(a?){30}a{30}b", "((a+)+)+c"):
            with self.subTest(pattern=pattern):
                started = time.perf_counter()
                self.assertEqual(ops.search(hostile.main, pattern).matches, ())
                self.assertLess(time.perf_counter() - started, 10.0)

    def test_vfs_search_agrees_with_re(self):
        corpus = [b"", b"abc", b"aaa", b"x = 1", b"def f(x):", b"  return x + 1", b"TODO: fix later", b"a.b",
                  b"tab\there", b"end$", b"^start", b"a-b_c", b"12:34", b"[x]", b"foo|bar", b"AbC", b"ba", b"aab"]
        patterns = ["abc", "^a", "a$", "^$", "a*", "a+b", "ab?c", "a{2}", "a{1,2}b", "a{2,}", "[a-c]+$", "[^a]",
                    "\\d+", "\\w+\\(", "\\s", "\\S+$", "x|y", "(ab|ba)", "(?:a|b)c", "\\.", "\\$", "\\^", "\\[x\\]",
                    "foo\\|bar", "^(a|b)*$", "TODO", ".", "^.{3}$", "[-_]", "[]x]", "[a\\]]", "\\t", "re(t|s)urn"]
        mount = mount_of({"/c%02d" % i: line for i, line in enumerate(corpus)})
        for pattern in patterns:
            with self.subTest(pattern=pattern):
                expected = sorted("/c%02d" % i for i, line in enumerate(corpus)
                                  if re.search(pattern.encode(), line))
                got = sorted(m.name for m in ops.search(mount.main, pattern).matches)
                self.assertEqual(got, expected)
        folded = ops.search(mount.main, "abc", ignore_case=True).matches
        self.assertEqual(sorted(m.name for m in folded), ["/c01", "/c15"])
        # Terminal newline does not create a synthetic trailing blank line; real blank lines stay intact.
        nl = mount_of({"/one.txt": b"not empty\n", "/blank.txt": b"\n", "/two.txt": b"a\n\n", "/mid.txt": b"a\n\nb\n"})
        self.assertEqual(ops.search(nl.main, "^$", prefix="/one.txt").matches, ())
        self.assertEqual(ops.search(nl.main, "$", prefix="/one.txt").matches, (ops.Match("/one.txt", 1, "not empty"),))
        self.assertEqual(ops.search(nl.main, "^$", prefix="/blank.txt").matches, (ops.Match("/blank.txt", 1, ""),))
        self.assertEqual(ops.search(nl.main, "^$", prefix="/two.txt").matches, (ops.Match("/two.txt", 2, ""),))
        self.assertEqual(ops.search(nl.main, "^$", prefix="/mid.txt").matches, (ops.Match("/mid.txt", 2, ""),))

    def test_vfs_fast_path_no_spawn(self):
        self.make({"a.txt": b"one\ntwo\n", "src/b.py": b"print(2)\n"})
        mount = overlay.Mount(capture.capture_tree(self.root))
        branch = mount.fork(mount.main)
        calls = []

        def refuse(name):
            def fake(*args, **kwargs):
                calls.append(name)
                raise AssertionError("%s was called on the fast path" % name)
            return fake

        targets = [(subprocess, "Popen"), (os, "system"), (os, "popen")]
        targets += [(os, n) for n in ("posix_spawn", "posix_spawnp", "fork", "forkpty", "execv", "execve",
                                      "spawnv", "spawnve", "startfile") if hasattr(os, n)]
        patches = [mock.patch.object(owner, attr, refuse("%s.%s" % (owner.__name__, attr)))
                   for owner, attr in targets]
        for patch in patches:
            patch.start()
        try:
            self.assertEqual(ops.ls(branch), (("a.txt", "file"), ("src", "dir")))
            self.assertEqual(ops.cat(branch, "/a.txt"), b"one\ntwo\n")
            self.assertEqual(ops.stat(branch, "/src").kind, "dir")
            self.assertEqual(ops.glob(branch, "/**/*.py"), ("/src/b.py",))
            self.assertEqual(len(ops.search(branch, "^t.o$").matches), 1)
            patch_text = b"--- a/a.txt\n+++ b/a.txt\n@@ -1,1 +1,1 @@\n-one\n+ONE\n"
            self.assertEqual(ops.apply_patch(branch, patch_text, expected_generation=0).generation, 1)
            for verb in ops.FAST_PATH_VERBS:
                self.assertEqual(classify.classify(plan_for(verb)), (classify.IN_PROCESS, "bounded_vfs_verb"))
        finally:
            for patch in reversed(patches):
                patch.stop()
        self.assertEqual(calls, [])
        self.assertEqual(len(calls), 0)
        for module in (names, capture, overlay, ops, classify):
            with self.subTest(module=module.__name__):
                self.assertNotIn("subprocess", vars(module))
                self.assertNotIn("socket", vars(module))


if __name__ == "__main__":
    unittest.main()
