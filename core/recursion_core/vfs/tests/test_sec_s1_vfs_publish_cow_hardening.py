"""Closed races: a symlink-following chmod, an unchecked staged file, and an unconfined workspace copy."""

import contextlib
import ctypes
import errno
import os
import stat
import sys
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.vfs import capture, cow_substrate as cow, cow_win32 as win, guard, overlay, publish
from recursion_core.vfs.tests.support import TreeCase, read, tree_bytes, write
from recursion_core.vfs.tests.test_review import DescriptorBridge

DEVICES = ("CON", "PRN", "AUX", "NUL", "COM1", "COM9", "LPT1", "LPT9", "CONIN$", "CONOUT$")


class PlanCase(TreeCase):
    def setUp(self):
        super().setUp()
        self.checkout = self.sub("checkout")
        self.victim = write(self.root, "victim", b"secret\n", 0o600)

    def plan(self, changes):
        self.make({"a": b"old\n"}, self.checkout)
        mount = overlay.Mount(capture.capture_tree(self.checkout))
        mount.main.commit(changes, 0)
        return publish.prepare_publish(mount, mount.main, self.checkout)

    def path(self, name):
        return os.path.join(self.checkout, name)

    def staged(self):
        return {name[-3:]: name for name in os.listdir(self.checkout) if name.startswith(publish.STAGE_PREFIX)}


class LinkBridge(DescriptorBridge):
    """The bridge plus simulated symlinks, so that no host needs the right to make one.

    ``links`` maps the path of a stand-in file to its target. As on POSIX, ``open`` with ``O_NOFOLLOW`` refuses
    a link, ``chmod`` follows it, and ``rename``, ``link`` and ``unlink`` act on the link itself.
    """

    NOFOLLOW = 1 << 29

    def __init__(self):
        super().__init__()
        self.links = {}

    def __enter__(self):
        super().__enter__()
        self.stack.enter_context(mock.patch.object(os, "O_NOFOLLOW", self.NOFOLLOW))
        return self

    def open(self, path, flags, mode=0o777, *, dir_fd=None):
        full = self.path(path, dir_fd)
        if full in self.links:
            if flags & self.NOFOLLOW:
                raise OSError(errno.ELOOP, "a symbolic link", path)
            full = self.links[full]
        return super().open(full, flags & ~self.NOFOLLOW, mode)

    def chmod(self, path, mode, *, dir_fd=None):
        full = self.path(path, dir_fd)
        return super().chmod(self.links.get(full, full), mode)

    def rename(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        super().rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        old, new = self.path(src, src_dir_fd), self.path(dst, dst_dir_fd)
        if old in self.links:
            self.links[new] = self.links.pop(old)

    def link(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
        super().link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        old = self.path(src, src_dir_fd)
        if old in self.links:
            self.links[self.path(dst, dst_dir_fd)] = self.links[old]

    def unlink(self, path, *, dir_fd=None):
        super().unlink(path, dir_fd=dir_fd)
        self.links.pop(self.path(path, dir_fd), None)


class RollbackChmodTests(PlanCase):
    """Without ``RENAME_EXCHANGE``, a rollback must never change the mode of a file outside the stage."""

    def test_a_simulated_link_swap_never_reaches_the_victim_mode(self):
        plan = self.plan({"/a": b"new\n"})
        with LinkBridge() as bridge:
            bridge.chmod(self.path("a"), 0o755)
            bridge.chmod(self.victim, 0o600)
            real_rename = bridge.rename

            def race(src, dst, **kwargs):
                if src == "a":
                    write(self.checkout, "a", b"stand-in\n")
                    bridge.links[self.path("a")] = self.victim
                return real_rename(src, dst, **kwargs)

            with mock.patch.object(publish, "_rename2_fn", return_value=None), \
                    mock.patch.object(os, "rename", race), \
                    self.assertRaises(publish.PublishRefused) as caught:
                publish._publish_by_fd(plan, "link")
            self.assertEqual(bridge.modes[self.victim], 0o600)
            self.assertEqual(bridge.links, {self.path("a"): self.victim})
        self.assertEqual(caught.exception.code, "rolled_back")
        self.assertEqual(self.staged(), {})
        self.assertEqual(read(self.root, "victim"), b"secret\n")

    def roll_back(self, entry, mode):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        root_fd, stage_fd = os.open(self.checkout, flags), os.open(self.path("stage"), flags)
        try:
            with mock.patch.object(publish, "_rename2_fn", return_value=None):
                return publish._roll_back([("displaced", (), None, "a", (entry, mode))], root_fd, stage_fd, flags, {})
        finally:
            os.close(stage_fd)
            os.close(root_fd)

    def test_rollback_refuses_a_link_or_directory_in_place_of_the_backup(self):
        self.make({"stage/link": b"stand-in\n", "stage/dir/keep": b"keep\n"}, self.checkout)
        for entry in ("link", "dir"):
            with self.subTest(entry=entry), LinkBridge() as bridge:
                bridge.links[os.path.join(self.path("stage"), "link")] = self.victim
                bridge.modes[self.victim] = 0o600
                self.assertEqual(self.roll_back(entry, 0o755), ["displaced a"])
                self.assertEqual(bridge.modes, {self.victim: 0o600})
                self.assertEqual((bridge.dirs, bridge.files), ({}, {}))
                self.assertFalse(os.path.lexists(self.path("a")))

    def test_rollback_restores_the_mode_of_a_verified_backup(self):
        self.make({"stage/b0": b"old\n"}, self.checkout)
        by_name = AssertionError("a chmod by name can follow a link swapped in after the check")
        with LinkBridge() as bridge, mock.patch.object(os, "chmod", side_effect=by_name):
            self.assertEqual(self.roll_back("b0", 0o755), [])
            self.assertEqual(bridge.modes, {os.path.join(self.path("stage"), "b0"): 0o755})
        self.assertEqual(read(self.checkout, "a"), b"old\n")

    @unittest.skipUnless(os.name == "posix", "POSIX symbolic links and modes")
    def test_a_posix_link_swap_preserves_the_victim_mode(self):
        plan = self.plan({"/a": b"new\n"})
        os.chmod(self.path("a"), 0o755)
        real_rename = os.rename

        def race(src, dst, **kwargs):
            if src == "a":
                os.unlink(self.path("a"))
                os.symlink(self.victim, self.path("a"))
            return real_rename(src, dst, **kwargs)

        with mock.patch.object(publish, "_rename2_fn", return_value=None), \
                mock.patch.object(os, "rename", race), self.assertRaises(publish.PublishRefused) as caught:
            publish._publish_by_fd(plan, "link")
        self.assertEqual(stat.S_IMODE(os.stat(self.victim).st_mode), 0o600)
        self.assertEqual(caught.exception.code, "rolled_back")
        self.assertEqual(os.readlink(self.path("a")), self.victim)
        self.assertEqual(self.staged(), {})


class StagedTamperTests(PlanCase):
    """The by-path publish keeps the original until the landed bytes are known to be the approved ones."""

    EVIL = b"evil\n"

    def refused(self, plan):
        with self.assertRaises(publish.PublishRefused) as caught:
            publish._publish_by_path(plan, "tamper")
        return caught.exception

    def tamper(self, path):
        before = guard.identity(path)
        with open(path, "r+b") as handle:
            handle.write(self.EVIL)
            handle.truncate()
        self.assertEqual(guard.identity(path), before)

    @contextlib.contextmanager
    def around_landing(self, before=False):
        """Overwrite the staged file in place immediately before, or after, it moves onto the target."""
        name = "rename" if os.name == "nt" else "link"
        real = getattr(os, name)

        def move(src, dst, **kwargs):
            landing = str(src).endswith(".tmp")
            if landing and before:
                self.tamper(src)
            real(src, dst, **kwargs)
            if landing and not before:
                self.tamper(dst)
        with mock.patch.object(publish.os, name, move):
            yield

    def test_a_staged_file_overwritten_in_place_never_lands(self):
        plan = self.plan({"/a": b"new\n"})
        real_rename = os.rename

        def displaced(src, dst, **kwargs):
            real_rename(src, dst, **kwargs)
            if str(dst).endswith(".bak"):
                self.tamper(self.path(self.staged()["tmp"]))

        with mock.patch.object(publish.os, "rename", displaced):
            refusal = self.refused(plan)
        self.assertEqual(refusal.code, "host_changed")
        self.assertEqual(tree_bytes(self.checkout), {"a": b"old\n"})

    def test_an_overwrite_at_the_landing_keeps_the_backup(self):
        for before in (True, False):
            with self.subTest(before=before):
                plan = self.plan({"/a": b"new\n"})
                with self.around_landing(before):
                    refusal = self.refused(plan)
                self.assertEqual(refusal.code, "rollback_incomplete")
                backup = self.staged()["bak"]
                self.assertIn(self.path(backup), refusal.detail)
                self.assertEqual(tree_bytes(self.checkout), {"a": self.EVIL, backup: b"old\n"})
                os.remove(self.path(backup))

    def test_an_added_file_overwritten_at_the_landing_is_reported(self):
        plan = self.plan({"/b": b"new\n"})
        with self.around_landing():
            refusal = self.refused(plan)
        self.assertEqual((refusal.code, refusal.detail), ("rollback_incomplete", "recovery=" + self.path("b")))
        self.assertEqual(tree_bytes(self.checkout), {"a": b"old\n", "b": self.EVIL})

    def test_an_undisturbed_publish_still_lands(self):
        for changes, left in (({"/a": b"new\n"}, {"a": b"new\n"}), ({"/b": b"b\n"}, {"a": b"old\n", "b": b"b\n"})):
            with self.subTest(left=left):
                self.assertEqual(publish._publish_by_path(self.plan(changes), "plain"), "replace")
                self.assertEqual(tree_bytes(self.checkout), left)


class DeviceNameTests(TreeCase):
    def test_windows_device_names_are_refused_in_any_position(self):
        names = [spelled for name in DEVICES for spelled in (name, name.lower(), name + ".txt", "sub/" + name,
                                                             name + "/leaf", "sub\\" + name + ".tar.gz")]
        os.mkdir(os.path.join(self.root, "sub"))
        for name in names:
            with self.subTest(name=name):
                with self.assertRaises(cow.CowRefused) as caught:
                    cow.resolve_confined(Path(self.root), name)
                self.assertEqual(caught.exception.code, "E_COW_ESCAPE")

    def test_names_that_only_resemble_a_device_are_accepted(self):
        for name in ("CONSOLE", "nul_", "COM0", "COM10", "LPT", "xCON", "file.con"):
            with self.subTest(name=name):
                self.assertEqual(cow.resolve_confined(Path(self.root), name), Path(self.root) / name)


class WorkspaceRaceTests(TreeCase):
    """A swap after ``resolve_confined`` accepted a path must not bring outside bytes into a workspace."""

    def setUp(self):
        super().setUp()
        self.make({"src/dir/file": b"source\n", "src/top": b"top\n", "outside/file": b"secret\n"})
        self.src, self.outside = Path(self.root, "src"), Path(self.root, "outside")
        self.pool = Path(self.sub("pool"))
        self.copied = []

    def copy(self, inp, dest):
        self.copied.append(inp.read())
        dest.write_bytes(self.copied[-1])

    def make_workspace(self, copy=None):
        backend = win.WinDevDriveRefsPoolBackend(self.pool, volume_inspector=lambda _: ("ReFS", 1),
                                                 duplicate_fn=copy or self.copy)
        return backend._make(self.src, 2)

    def refused(self, code="E_COW_ESCAPE", copy=None):
        with self.assertRaises(cow.CowRefused) as caught:
            self.make_workspace(copy)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(b"secret\n", self.copied)
        self.assertEqual(list(self.pool.iterdir()), [])

    def swap_after_check(self, name, action):
        real, done = win.resolve_confined, []

        def resolve(root, rel):
            path = real(root, rel)
            if Path(rel) == Path(name) and not done:
                done.append(path)
                action(path)
            return path
        return mock.patch.object(win, "resolve_confined", resolve)

    def link_at(self, name, target):
        """Simulate a link at ``name``: ``lstat`` sees the entry and ``open`` reaches ``target``."""
        real = Path.open

        def follow(path, *args, **kwargs):
            return real(target if path == name else path, *args, **kwargs)
        return mock.patch.object(Path, "open", follow)

    def test_an_undisturbed_tree_is_copied_and_let_go(self):
        handle = self.make_workspace()
        self.assertEqual(tree_bytes(handle.workspace), {"dir": "<dir>", "dir/file": b"source\n", "top": b"top\n"})
        os.rename(self.src, str(self.src) + "-moved")  # no directory is held once the copy is done
        handle.release()
        self.assertEqual(list(self.pool.iterdir()), [])

    def test_a_simulated_link_opened_in_the_race_window_is_refused(self):
        for target in (self.outside / "file", self.src / "top"):
            with self.subTest(target=target), self.link_at(self.src / "dir" / "file", target):
                self.refused()

    def test_the_copy_reads_the_very_handle_that_was_checked(self):
        checked, used, real = [], [], guard.PathGuard.verify_fd

        def verify_fd(held, fd):
            checked.append((held.root, fd))
            real(held, fd)

        def copy(inp, dest):
            used.append((str(self.src), inp.fileno()))
            self.assertEqual(checked, used)
            dest.touch()

        with mock.patch.object(guard.PathGuard, "verify_fd", verify_fd):
            self.make_workspace(copy).release()
        self.assertEqual(len(used), 2)

    def test_the_extent_copy_uses_the_given_handle(self):
        dll, sources, dest = mock.Mock(), [], self.pool / "copy"

        def space(_root, unit, sector, *_counts):
            unit._obj.value, sector._obj.value = 8, 512
            return 1

        def control(_handle, code, extents, *_rest):
            sources.append((code, extents._obj.source, extents._obj.length))
            return 1

        dll.GetDiskFreeSpaceW.side_effect, dll.DeviceIoControl.side_effect = space, control
        msvcrt = mock.Mock(get_osfhandle=lambda fd: fd + 1000)
        with mock.patch.object(win, "_kernel", return_value=(ctypes, dll)), \
                mock.patch.dict(sys.modules, msvcrt=msvcrt), open(self.src / "top", "rb") as inp:
            win._duplicate(inp, dest)
            self.assertEqual(sources, [(win.FSCTL_DUPLICATE_EXTENTS_TO_FILE, inp.fileno() + 1000, 4096)])
        self.assertEqual(dest.stat().st_size, len(b"top\n"))

    def test_a_directory_is_pinned_before_it_is_listed(self):
        events, real_pin, real_scandir = [], guard.PathGuard.pin, os.scandir

        def pin(held, path):
            events.append(("pin", os.fspath(path)))
            real_pin(held, path)

        def scandir(path):
            events.append(("list", str(path)))  # rmtree lists descriptors on POSIX
            return real_scandir(path)

        with mock.patch.object(guard.PathGuard, "pin", pin), mock.patch.object(os, "scandir", scandir):
            self.make_workspace().release()
        inner = str(self.src / "dir")
        self.assertIn(("pin", inner), events)
        self.assertLess(events.index(("pin", inner)), events.index(("list", inner)))

    def test_a_failed_pin_or_final_check_is_an_escape(self):
        for path in (self.src / "dir" / "file", self.src / "top"):
            path.unlink()  # no file is left whose own check could find the move
        for name in ("pin", "verify"):
            with self.subTest(name=name), \
                    mock.patch.object(guard.PathGuard, name, side_effect=OSError("held directory moved")):
                self.refused()

    def test_a_failed_copy_stays_an_unavailable_tier(self):
        self.refused("E_COW_TIER_UNAVAILABLE", mock.Mock(side_effect=OSError(errno.ENOSPC, "full")))

    @unittest.skipUnless(os.name == "posix", "POSIX symbolic links")
    def test_a_real_link_swapped_in_after_the_check_is_refused(self):
        def swap(path):
            path.unlink()
            path.symlink_to(self.outside / "file")
        with self.swap_after_check("dir/file", swap):
            self.refused()

    @unittest.skipUnless(guard._win_handle_supported(), "Windows handle confinement")
    def test_a_junction_swapped_in_after_the_check_is_refused(self):
        import _winapi

        def swap(path):
            os.rename(path, str(path) + "-moved")
            _winapi.CreateJunction(str(self.outside), str(path))
            self.links.append(str(path))
        with self.swap_after_check("dir", swap):
            self.refused()

    @unittest.skipUnless(guard._win_handle_supported(), "Windows handle confinement")
    def test_the_source_cannot_be_replaced_while_it_is_copied(self):
        refused = []

        def copy(inp, dest):
            for path in (Path(inp.name), Path(inp.name).parent, self.src):
                with self.assertRaises(OSError):
                    os.rename(path, str(path) + "-moved")
                refused.append(path)
            dest.touch()

        self.make_workspace(copy).release()
        self.assertEqual(len(refused), 6)


if __name__ == "__main__":
    unittest.main()
