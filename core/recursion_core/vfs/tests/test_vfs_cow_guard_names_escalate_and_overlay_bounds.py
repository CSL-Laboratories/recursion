"""VFS bounds and teardown on temporary folders with recorded commands. Nothing is mounted."""
from __future__ import annotations

import csv
import errno
import io
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import chain, repeat
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.vfs import capture, classify, escalate, guard, names, overlay
from recursion_core.vfs import cow_darwin as mac
from recursion_core.vfs import cow_linux as linux
from recursion_core.vfs import cow_substrate as cow
from recursion_core.vfs import cow_win32 as win

T = cow.CowTier
ADV = cow.Isolation.ADVERSARIAL
LOCAL = cow.Isolation.NON_ADVERSARIAL
GONE = "E_COW_TIER_UNAVAILABLE"
HUGE = 10 ** 5000  # over the interpreter's limit for int to str conversion
BAD_COUNTS = (True, math.nan, math.inf, 5000.0, -1, 1 << 63, HUGE, "5000", None)
BAD_BYTES = "import sys; sys.stdout.buffer.write(b'ok\\x81\\xff')"  # neither UTF-8 nor cp1252


class SlyText(str):
    """A ``str`` that answers every check as a harmless name would and still joins as ``..``."""

    __hash__ = str.__hash__

    def __eq__(self, other):
        return False

    def replace(self, *args):
        return self

    def split(self, *args):
        return [SlyText("..")]

    def startswith(self, *args):
        return False

    def endswith(self, *args):
        return False


class Backend:
    """A provider whose probe, workspace and failure are given by the test."""

    def __init__(self, tier=T.LINUX_OVERLAY_USERXATTR, *, workspace=None, verify=None, **probe):
        self.tier, self.workspace, self.released = tier, workspace, 0
        self.isolation = LOCAL if tier == T.DARWIN_SEATBELT_NONADV else ADV
        self.report = {"tier": tier, "available": True, "os_name": "test", "fs_type": "ext4",
                       "supports_adversarial": self.isolation is ADV} | probe
        self.verify = verify or (lambda handle: None)

    def probe(self, src=None):
        return cow.ProbeResult(**self.report)

    def provision(self, src, n_files):
        return cow.CowHandle(self.tier, src, self.workspace or src.parent / "box", self.isolation, n_files)

    def release(self, handle):
        self.released += 1


class Commands:
    """A command runner that records each argv and lets a test act on one of them."""

    def __init__(self, **actions):
        self.actions, self.calls = actions, []

    def __call__(self, *argv):
        argv = argv[0] if len(argv) == 1 else argv
        self.calls.append(argv)
        for word, action in self.actions.items():
            if any(part == word or part.endswith("/" + word) for part in argv[:3]):
                return action(argv)
        return ""

    def count(self, word):
        return sum(any(part == word or part.endswith("/" + word) for part in argv[:3]) for argv in self.calls)


def raising(error):
    return mock.Mock(side_effect=error)


def landing(effect, error):
    def action(argv):
        effect(argv)
        raise error
    return action


def first_removal_fails(error):
    attempts = chain([error], repeat(mock.DEFAULT))
    return mock.patch.object(shutil, "rmtree", wraps=shutil.rmtree, side_effect=attempts)


class Folder(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="vfs-bounds-", ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.src = self.root / "src"
        self.src.mkdir()
        (self.src / "file").write_bytes(b"source")
        self.store = self.root / "store"
        self.store.mkdir()

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(cow.CowRefused) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def left(self):
        return sorted(path.name for path in self.store.iterdir())

    def enter(self, *patches):
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def refs(self, **kwargs):
        kwargs.setdefault("duplicate_fn", shutil.copyfile)
        return win.WinDevDriveRefsPoolBackend(self.store, volume_inspector=lambda _: ("ReFS", 1), **kwargs)

    def templates(self, clone=shutil.copytree, kind=mac.DarwinTemplatePoolBackend, **kwargs):
        self.enter(mock.patch.object(sys, "platform", "darwin"))
        return kind(fs_detector=lambda _: "apfs", temp_root=self.store, clone_fn=clone, **kwargs)


class ConfinementTests(Folder):
    def test_parts_refuse_devices_control_characters_and_lying_types(self):
        refused = ("CON", "nul.txt", "sub/AUX", "sub/com1.log/x", "LPT9", "CONIN$", "prn .txt", "COM\xb9", "lpt\xb3.c",
                   "a\nb", "a\x1b[2J", "x\ty", b"file", SlyText("file"), 7, None)
        for value in refused:
            with self.subTest(value=ascii(value)):
                self.refused("E_COW_ESCAPE", cow.resolve_confined, self.src, value)
                self.refused("E_COW_ESCAPE", cow._parts, value)  # some hosts refuse these names by themselves
        for value in ("file", "COM10", "console", "auxiliary.c", "a b", "caf\xe9", ".git", Path("file")):
            with self.subTest(accepted=ascii(value)):
                self.assertEqual(cow.resolve_confined(self.src, value), self.src / value)

    def test_superscript_ports_are_devices(self):
        for name in ("COM\xb9", "com\xb2.txt", "LPT\xb3"):
            self.assertTrue(names.is_device(name), ascii(name))
        for name in ("COM0", "COM10", "LPT", "COM\u2074"):
            self.assertFalse(names.is_device(name), ascii(name))

    def test_a_link_to_a_drive_mount_is_a_drive_mount(self):
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(linux, "filesystem", return_value=""):
            with mock.patch.object(cow.os.path, "realpath", return_value="/mnt/c/tree"):
                self.assertTrue(cow.is_drvfs_path(self.src))
                self.assertFalse(cow.is_drvfs_path(self.root / "absent"))
            with mock.patch.object(cow.os.path, "realpath", return_value="/home/tree"):
                self.assertFalse(cow.is_drvfs_path(self.src))

    def test_the_sentinel_refuses_a_workspace_around_its_source(self):
        handle = cow.CowHandle(T.DARWIN_CLONEFILE, self.src, self.root, LOCAL, 1)
        self.refused("E_COW_ESCAPE", cow.verify_sentinel, handle)
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ["src", "store"])
        handle = cow.CowHandle(T.DARWIN_CLONEFILE, self.src, self.store, LOCAL, 1)
        cow.verify_sentinel(handle)
        self.assertEqual(self.left(), [])


class FakeKernel:
    """The ``os`` module of a POSIX host with one planted entry of ``kind``; every descriptor is tracked."""

    name, O_NOFOLLOW, O_DIRECTORY, O_NONBLOCK, O_CLOEXEC, O_PATH = "posix", 0x100, 0x200, 0x800, 0x1000, 0x2000

    def __init__(self, kind):
        self.kind, self.opened, self.held, self.blocking = kind, [], set(), []

    def __getattr__(self, name):
        if name == "uname":
            raise AttributeError(name)  # take the descriptor walk, not openat2
        return getattr(os, name)

    def open(self, path, flags, mode=0o777, *, dir_fd=None):
        self.opened.append((path, flags))
        self.held.add(len(self.opened))
        return len(self.opened)

    def fstat(self, fd):
        kind = stat.S_IFDIR if self.opened[fd - 1][1] & self.O_DIRECTORY else self.kind
        return SimpleNamespace(st_mode=kind | 0o600, st_dev=1)

    def close(self, fd):
        self.held.remove(fd)

    def set_blocking(self, fd, blocking):
        self.blocking.append((fd, blocking))


class DescriptorTests(Folder):
    def open(self, kind, rel="sub/entry", flags=0):
        kernel, seen = FakeKernel(kind), []
        with mock.patch.object(cow, "os", kernel), \
                mock.patch.object(cow, "resolve_confined", lambda root, name: seen.append(name)):
            try:
                return cow.open_confined_fd(self.src, rel, flags), kernel, seen
            except cow.CowRefused as exc:
                return exc.code, kernel, seen

    def test_a_planted_fifo_or_device_is_refused_and_closed(self):
        for kind in (stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK):
            with self.subTest(kind=oct(kind)):
                got, kernel, _ = self.open(kind)
                self.assertEqual((got, kernel.held), ("E_COW_ESCAPE", set()))
                self.assertTrue(kernel.opened[-1][1] & kernel.O_NONBLOCK, "the open itself could block")

    def test_a_regular_file_is_handed_over_as_it_was_asked_for(self):
        fd, kernel, _ = self.open(stat.S_IFREG)
        self.assertEqual((kernel.held, kernel.blocking), ({fd}, [(fd, True)]))
        for flag in (FakeKernel.O_NONBLOCK, FakeKernel.O_PATH):
            fd, kernel, _ = self.open(stat.S_IFREG, flags=flag)
            self.assertEqual((kernel.held, kernel.blocking), ({fd}, []))
            self.assertEqual(kernel.opened[-1][1] & (kernel.O_NONBLOCK | kernel.O_PATH), flag)

    def test_the_name_checked_is_the_name_opened(self):
        class Turning:
            answers = ["one", "two", "three"]

            def __fspath__(self):
                return self.answers.pop(0)

        _, kernel, seen = self.open(stat.S_IFREG, os.PathLike.register(Turning)())
        self.assertEqual((seen, kernel.opened[-1][0]), (["one"], "one"))

    def test_confined_open_refuses_a_real_fifo_or_an_unsupported_host(self):
        if os.name != "posix":
            self.refused("E_COW_BACKEND_UNAVAILABLE", cow.open_confined_fd, self.src, "file")
            return
        os.mkfifo(self.src / "pipe", 0o600)
        keep = os.open(self.src / "pipe", os.O_RDWR | os.O_NONBLOCK)  # so a blocking open would return too
        self.addCleanup(os.close, keep)
        for name, call in (("openat2", cow._openat2), ("walk", raising(OSError(errno.ENOSYS, "")))):
            with self.subTest(by=name), mock.patch.object(cow, "_openat2", call):
                self.refused("E_COW_ESCAPE", cow.open_confined_fd, self.src, "pipe")
                fd = cow.open_confined_fd(self.src, "file")
                try:
                    self.assertTrue(os.get_blocking(fd))
                    self.assertEqual(os.read(fd, 9), b"source")
                finally:
                    os.close(fd)


class SelectTests(Folder):
    def select(self, backend, n_files=1, isolation=ADV, system="linux", **kwargs):
        return cow.select(self.src, n_files, isolation, backends=[backend], platform_override=system, **kwargs)

    def test_a_loosely_typed_probe_is_refused(self):
        for field, value in (("available", "no"), ("available", 1), ("supports_adversarial", "false"),
                             ("warm_slots", math.nan), ("warm_slots", True), ("fs_type", None)):
            with self.subTest(field=field, value=value):
                backend = Backend(**{field: value})
                self.refused("E_COW_BACKEND_UNAVAILABLE", self.select, backend)
                self.assertEqual(backend.released, 0)

    def test_only_a_literal_true_opts_in_to_the_weaker_tier(self):
        for value in ("false", "0", 1, [False]):
            with self.subTest(value=value):
                self.refused(GONE, self.select, Backend(T.DARWIN_SEATBELT_NONADV), 1, LOCAL, "darwin",
                             operator_seatbelt=value)
        handle = self.select(Backend(T.DARWIN_SEATBELT_NONADV), 1, LOCAL, "darwin", operator_seatbelt=True)
        self.assertEqual(handle.tier, T.DARWIN_SEATBELT_NONADV)

    def test_a_bad_count_is_refused_and_never_reaches_the_audit_event(self):
        for value in BAD_COUNTS + ("secret\npath",):
            with self.subTest(value=str(type(value))):
                events = []
                self.refused(GONE, self.select, Backend(), value,
                             audit_sink=lambda event: events.append(json.loads(json.dumps(event, allow_nan=False))))
                self.assertEqual([(e["decision"], e["n_files"]) for e in events], [("refused", None)])

    def test_a_failing_audit_sink_never_replaces_the_refusal_or_the_interrupt(self):
        sink = raising(RuntimeError("audit store is down"))
        self.refused("E_COW_NO_FALLBACK", self.select, Backend(available=False), audit_sink=sink)
        for error in (KeyboardInterrupt, SystemExit):
            backend = Backend(verify=raising(error()))
            with self.subTest(error=error.__name__), self.assertRaises(error) as caught:
                self.select(backend, audit_sink=sink)
            self.assertEqual(backend.released, 1)
            self.assertIn("audit sink failed: RuntimeError", caught.exception.__notes__)
        backend = Backend()  # an unaudited selection is still never handed out
        self.refused("E_COW_BACKEND_UNAVAILABLE", self.select, backend, audit_sink=sink)
        self.assertEqual(backend.released, 1)


class HandleTests(Folder):
    def test_release_removes_what_was_issued_and_nothing_else(self):
        victim = self.root / "victim"
        (victim / "inner").mkdir(parents=True)
        (victim / "keep").write_bytes(b"keep")
        pool = self.refs()
        handle = pool.provision(self.src, 1)
        handle.workspace = victim
        handle.release()
        self.assertTrue((victim / "keep").exists(), "release deleted a folder it never made")
        clone = self.templates(kind=mac.DarwinClonefileBackend)
        handle = clone.provision(self.src, 1)
        handle.workspace = victim / "inner"
        handle.release()
        self.assertTrue((victim / "keep").exists(), "release deleted a folder it never made")
        self.assertEqual(self.left(), [])
        box = self.store / "box"
        (box / "merged").mkdir(parents=True)
        run = Commands()
        handle = cow.CowHandle(T.LINUX_OVERLAY_USERXATTR, self.src, box / "merged", ADV, 1, meta={"root": box},
                               _backend=linux.LinuxOverlayUserxattrBackend(runner=run))
        handle.meta["root"] = victim
        handle.release()
        self.assertTrue((victim / "keep").exists(), "release deleted a folder it never made")
        self.assertEqual((self.left(), run.calls), ([], [["/bin/umount", "-i", str(box / "merged")]]))

    def test_a_release_from_inside_a_release_does_not_deadlock(self):
        backend = Backend()
        handle = cow.CowHandle(backend.tier, self.src, self.store, ADV, 1, _backend=backend)
        calls = []

        def release(given):
            calls.append(given)
            given.release()

        backend.release = release
        worker = threading.Thread(target=handle.release, daemon=True)
        worker.start()
        worker.join(3)
        self.assertFalse(worker.is_alive(), "release waits for itself")
        self.assertEqual((len(calls), handle.released), (1, True))

    def test_release_removes_entries_a_worker_left_read_only(self):
        outside = self.root / "outside"
        outside.write_bytes(b"outside")
        outside.chmod(0o444)
        mode = stat.S_IMODE(outside.stat().st_mode)
        for backend in (self.refs(), self.templates(kind=mac.DarwinClonefileBackend)):
            with self.subTest(tier=backend.tier.value):
                handle = backend.provision(self.src, 1)
                locked = handle.workspace / "deep" / "locked"
                locked.mkdir(parents=True)
                (locked / "file").write_bytes(b"x")
                try:
                    (locked / "link").symlink_to(outside)
                except OSError:
                    pass  # Windows without the symlink privilege
                (locked / "file").chmod(0o444)
                locked.chmod(0o500)
                locked.parent.chmod(0o500)
                try:
                    handle.release()
                    self.assertEqual((self.left(), handle.released), ([], True))
                finally:
                    for path in (locked.parent, locked):
                        if path.exists():
                            path.chmod(0o700)
        self.assertEqual((outside.read_bytes(), stat.S_IMODE(outside.stat().st_mode)), (b"outside", mode))
        outside.chmod(0o600)

    def test_release_of_a_workspace_its_worker_removed_succeeds(self):
        handle = self.refs().provision(self.src, 1)
        shutil.rmtree(handle.workspace)
        handle.release()
        self.assertTrue(handle.released)

    def test_discard_never_changes_the_mode_of_a_link_target(self):
        for info, changed in ((SimpleNamespace(st_mode=stat.S_IFLNK | 0o444), 0),
                              (SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_file_attributes=0x401), 0),
                              (SimpleNamespace(st_mode=stat.S_IFREG | 0o444), 1)):
            with self.subTest(mode=oct(info.st_mode)), mock.patch.object(guard.os, "lstat", return_value=info), \
                    mock.patch.object(guard.os, "chmod") as chmod, mock.patch.object(guard.os, "remove") as remove:
                guard.discard("entry")
            self.assertEqual((chmod.call_count, remove.call_count), (changed, 1))


class PoolTests(Folder):
    def test_backends_refuse_a_count_that_is_not_a_bounded_int(self):
        pool, clone = self.templates(), self.templates(kind=mac.DarwinClonefileBackend)
        seat, refs = self.templates(kind=mac.DarwinSeatbeltNonAdvBackend), self.refs()
        for value in BAD_COUNTS:
            for call in (pool.warm, pool.provision, clone.provision, seat.provision, refs.warm, refs.provision):
                with self.subTest(value=str(type(value)), call=call.__qualname__):
                    self.refused(GONE, call, self.src, value)
        self.assertEqual(self.left(), [])

    def late_backends(self):
        def clone(src, dest):
            pool.close()
            return shutil.copytree(src, dest)

        def duplicate(src, dest):
            refs.close()
            shutil.copyfile(src, dest)

        pool, refs = self.templates(clone), self.refs(duplicate_fn=duplicate)
        return pool, refs

    def test_a_slot_that_lands_after_close_is_released(self):
        for backend in self.late_backends():
            with self.subTest(tier=backend.tier.value):
                self.refused(GONE, backend.warm, self.src, 5000)
                self.assertEqual((self.left(), backend.probe(self.src).warm_slots), ([], 0))

    def test_close_retries_a_failed_late_release(self):
        for backend in self.late_backends():
            with self.subTest(tier=backend.tier.value):
                with first_removal_fails(OSError(errno.EBUSY, "busy")), self.assertRaises(OSError):
                    backend.warm(self.src, 5000)
                self.assertEqual((len(self.left()), backend.probe(self.src).warm_slots), (1, 0))
                backend.close()
                self.assertEqual(self.left(), [])

    def test_close_releases_every_slot_and_keeps_a_failed_one_for_a_retry(self):
        for make in (self.templates, self.refs):
            for error in (OSError(errno.EBUSY, "busy"), KeyboardInterrupt()):
                backend = make()
                with self.subTest(tier=backend.tier.value, error=type(error).__name__):
                    for _ in range(3):
                        backend.warm(self.src, 5000)
                    with first_removal_fails(error), self.assertRaises(type(error)):
                        backend.close()
                    self.assertEqual(len(self.left()), 1)
                    backend.close()
                    self.assertEqual(self.left(), [])

    def test_warm_and_close_from_many_threads_leave_nothing(self):
        for backend in (self.templates(), self.refs()):
            with self.subTest(tier=backend.tier.value):
                barrier = threading.Barrier(9)

                def warm(_):
                    barrier.wait(10)
                    try:
                        backend.warm(self.src, 5000)
                    except cow.CowRefused as exc:
                        return exc.code
                    return "warm"

                with ThreadPoolExecutor(8) as threads:
                    done = [threads.submit(warm, i) for i in range(8)]
                    barrier.wait(10)
                    backend.close()
                    outcomes = {future.result(20) for future in done}
                self.assertLessEqual(outcomes, {"warm", GONE})
                self.assertEqual(self.left(), [])

    def test_a_cold_clone_counts_the_files_it_was_not_told_about(self):
        for i in range(4):
            (self.src / ("extra%d" % i)).write_bytes(b"x")
        with mock.patch.object(win, "TIER_FILE_THRESHOLD", 4):
            backend = self.refs()
            for declared in (0, 1, 4):
                with self.subTest(declared=declared):
                    self.refused("E_COW_COLD_REFS", backend.provision, self.src, declared)
                    self.assertEqual(self.left(), [])
            (self.src / "extra3").unlink()
            backend.provision(self.src, 0).release()
            backend.warm(self.src, 5)
            backend.close()
        self.assertEqual(self.left(), [])

    def test_a_failed_cleanup_never_hides_why_the_clone_failed(self):
        full = raising(OSError(errno.ENOSPC, "full"))
        for backend in (self.templates(full, mac.DarwinClonefileBackend), self.refs(duplicate_fn=full)):
            with self.subTest(tier=backend.tier.value), first_removal_fails(OSError(errno.EBUSY, "busy")):
                cause = self.refused(GONE, backend.provision, self.src, 1).__cause__
                self.assertEqual(cause.errno, errno.ENOSPC)
                self.assertIn("workspace cleanup failed", cause.__notes__[0])

    def test_a_guest_count_is_an_int(self):
        self.enter(mock.patch.object(sys, "platform", "darwin"))
        for count, available in ((True, False), (1.0, False), (1, True), (3, False)):
            with self.subTest(count=count):
                backend = mac.DarwinVzLinuxPoolBackend(sys.executable, macos_guests=count)
                self.assertIs(backend.probe().available, available)


class MountTeardownTests(Folder):
    """A command can fail, or be interrupted, after its effect landed; and a release can be tried twice."""

    def umount(self, argv):
        if not self.mounted:
            raise cow.CowRefused(GONE, "not mounted")
        self.mounted = False

    def overlay(self, **actions):
        self.mounted = False

        def mount(argv):
            self.mounted = True
            (self.store / Path(argv[-1]).parent.name / "work" / "work").mkdir()

        run = Commands(**({"umount": self.umount, "mount": mount} | actions))
        backend = linux.LinuxOverlayUserxattrBackend(runner=run, temp_root=self.store)
        backend.probe = lambda src=None: SimpleNamespace(available=True, reason_code=None)
        self.enter(mock.patch.object(linux.os.path, "ismount", lambda path: self.mounted),
                   mock.patch.object(linux, "is_drvfs_path", return_value=False),
                   mock.patch.object(linux, "any", lambda found: False, create=True))  # allow Windows paths here
        return backend, run, mount

    def test_an_overlay_mounted_just_before_an_interrupt_is_unmounted(self):
        for error in (KeyboardInterrupt(), cow.CowRefused(GONE, "timeout")):
            backend, run, mount = self.overlay()
            run.actions["mount"] = landing(mount, error)
            with self.subTest(error=type(error).__name__), self.assertRaises(type(error)) as caught:
                backend.provision(self.src, 1)
            self.assertIs(caught.exception, error)
            self.assertEqual((run.count("umount"), self.mounted, self.left()), (1, False, []))

    def test_a_tree_that_stays_mounted_is_kept_and_named(self):
        backend, run, mount = self.overlay(umount=raising(cow.CowRefused(GONE, "busy")))
        run.actions["mount"] = landing(mount, KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt) as caught:
            backend.provision(self.src, 1)
        self.assertEqual(len(self.left()), 1)
        self.assertIn(self.left()[0], caught.exception.__notes__[0])

    def retry(self, handle, run):
        with first_removal_fails(OSError(errno.EBUSY, "busy")), self.assertRaises(OSError):
            handle.release()
        self.assertFalse(handle.released)
        handle.release()
        self.assertEqual((handle.released, run.count("umount"), self.left()), (True, 1, []))

    def test_an_overlay_release_can_be_retried_after_its_unmount(self):
        backend, run, _ = self.overlay()
        self.retry(backend.provision(self.src, 1), run)

    def btrfs(self, **actions):
        def delete(argv):
            if not os.path.isdir(argv[-1]):
                raise cow.CowRefused(GONE, "no such subvolume")
            os.rmdir(argv[-1])

        run = Commands(**({"snapshot": lambda argv: os.mkdir(argv[-1]), "delete": delete} | actions))
        backend = linux.LinuxBtrfsSnapshotBackend(self.store, runner=run)
        backend.probe = lambda src=None: SimpleNamespace(available=True, reason_code=None)
        return backend, run

    def test_a_snapshot_made_just_before_a_failure_is_deleted(self):
        for error in (KeyboardInterrupt(), cow.CowRefused(GONE, "timeout")):
            backend, run = self.btrfs(snapshot=landing(lambda argv: os.mkdir(argv[-1]), error))
            with self.subTest(error=type(error).__name__), self.assertRaises(type(error)):
                backend.provision(self.src, 1)
            self.assertEqual((run.count("delete"), self.left()), (1, []))

    def test_a_snapshot_release_can_be_retried_after_its_delete(self):
        backend, run = self.btrfs()
        handle = backend.provision(self.src, 1)
        stray = handle.workspace.parent / "stray"
        stray.write_bytes(b"x")
        with self.assertRaises(OSError):
            handle.release()
        stray.unlink()
        handle.release()
        self.assertEqual((handle.released, run.count("delete"), self.left()), (True, 1, []))

    def wsl(self, **actions):
        guest = "/tmp/recursion.ABCDEFGHIJ"
        host = self.store / guest.lstrip("/")
        host.mkdir(parents=True)
        self.mounted = False

        def mkdir(argv):
            for path in argv[2:]:
                (self.store / path.lstrip("/")).mkdir()

        def mount(argv):
            self.mounted = True
            (host / "work" / "work").mkdir()  # the kernel makes this one

        run = Commands(**({"mktemp": lambda _: guest, "mkdir": mkdir, "umount": self.umount, "mount": mount} | actions))
        backend = win.WinWsl2VhdxOverlayBackend(runner=run)
        backend.probe = lambda src=None: SimpleNamespace(available=True, reason_code=None)
        backend._guest = lambda src: ("Distro", "/home/tree")
        self.enter(mock.patch.object(win, "Path", return_value=self.store))
        return backend, run, mount, host

    def test_a_failed_guest_mount_keeps_its_refusal_and_leaves_nothing(self):
        for landed in (True, False):
            for error in (KeyboardInterrupt(), cow.CowRefused(GONE, "timeout")):
                backend, run, mount, host = self.wsl()
                run.actions["mount"] = landing(lambda argv: (mount(argv), setattr(self, "mounted", landed)), error)
                with self.subTest(landed=landed, error=type(error).__name__):
                    with self.assertRaises(type(error)) as caught:
                        backend.provision(self.src, 1)
                    self.assertIs(caught.exception, error)
                    self.assertEqual((self.mounted, host.exists()), (False, False))
                shutil.rmtree(self.store / "tmp")

    def test_a_busy_guest_mount_is_never_walked(self):
        busy = raising(cow.CowRefused(GONE, "busy"))
        backend, run, mount, host = self.wsl(umount=busy, rmdir=busy)
        error = KeyboardInterrupt()
        run.actions["mount"] = landing(mount, error)
        with mock.patch.object(shutil, "rmtree") as remove, self.assertRaises(KeyboardInterrupt) as caught:
            backend.provision(self.src, 1)
        remove.assert_not_called()
        self.assertIs(caught.exception, error)
        self.assertEqual((run.count("umount"), self.mounted, host.exists()), (1, True, True))
        self.assertEqual(run.calls[-1], ("Distro", "/bin/rmdir", "/tmp/" + host.name + "/merged"))
        self.assertIn(host.name + "/merged", error.__notes__[0])

    def test_a_guest_release_can_be_retried_after_its_unmount(self):
        backend, run, _, host = self.wsl()
        handle = backend.provision(self.src, 1)
        with mock.patch.object(self, "left", lambda: [host.name] if host.exists() else []):
            self.retry(handle, run)

    def test_undecodable_command_output_is_not_an_escaping_error(self):
        argv = [sys.executable, "-c", BAD_BYTES]
        self.assertEqual(linux._run(argv)[:2], "ok")
        self.assertEqual(mac._helper(argv)[:2], "ok")
        real = subprocess.run
        with mock.patch.object(win, "_kernel"), mock.patch.dict(os.environ, SystemRoot=str(self.root)), \
                mock.patch.object(subprocess, "run", lambda given, **kwargs: real(argv, **kwargs)):
            self.assertEqual(win._wsl("Distro", "true")[:2], "ok")


class CaptureTests(Folder):
    def test_a_root_that_names_no_path_is_refused(self):
        for root in (str(self.src) + "\0x", str(self.src) + os.sep + "\0"):
            with self.subTest(root=ascii(root[-3:])), self.assertRaises(capture.CaptureRefused) as caught:
                capture.capture_tree(root)
            self.assertEqual(caught.exception.code, "not_directory")
        with self.assertRaises(capture.CaptureRefused):
            capture.capture_tree(str(self.src) + "\ud800")

    def test_a_bare_string_is_not_a_list_of_exclusions(self):
        for value in (".git", b".git", "g"):
            with self.subTest(value=value), self.assertRaises(TypeError):
                capture.capture_tree(str(self.src), exclude=value)
        self.assertEqual(capture.capture_tree(str(self.src), exclude=("file",)).names, ())

    def test_a_file_rewritten_during_its_read_is_refused(self):
        path, block = self.src / "file", 1 << 20
        real = os.read
        for by_fd in [False] + [True] * capture._by_fd_supported():
            path.write_bytes(b"a" * (2 * block))
            os.utime(path, ns=(10 ** 18, 10 ** 18))
            rewrites = [b"b" * (2 * block)]

            def read(fd, size):
                data = real(fd, size)
                if rewrites and data[:1] == b"a":
                    with open(path, "r+b") as handle:
                        handle.write(rewrites.pop())
                    os.utime(path, ns=(10 ** 18, 10 ** 18 + 10 ** 9))
                return data

            with self.subTest(by_fd=by_fd):
                with mock.patch.object(capture.os, "read", read), self.assertRaises(capture.CaptureRefused) as caught:
                    capture.capture_tree(str(self.src), by_fd=by_fd)
                self.assertEqual((caught.exception.code, rewrites), ("changed", []))
                files = capture.capture_tree(str(self.src), by_fd=by_fd).files
                self.assertEqual(files["/file"].data, b"b" * (2 * block))


def plan_for(**over):
    return {"verb": "run", "executable": "wasm", "native_code": False, "needs_gpu": False, "memory_mib": 64,
            "network": "none", "privileged": False, "escape": False, "scan_bytes": 0, "files": 0} | over


class MemoryCase(unittest.TestCase):
    def setUp(self):
        self.mount = overlay.Mount(capture.snapshot_from_files({"/a": b"base"}))

    def code(self, kind, fn, *args, **kwargs):
        with self.assertRaises(kind) as caught:
            fn(*args, **kwargs)
        return caught.exception.code


class OverlayTests(MemoryCase):
    def test_a_branch_is_named_by_an_exact_int(self):
        child = self.mount.fork(self.mount.main)
        self.assertIs(self.mount.branch(1), child)
        for value in (True, False, 1.0, 0.0, -1, 2, HUGE, "1", None, []):
            with self.subTest(value=str(type(value))):
                self.assertEqual(self.code(overlay.VfsError, self.mount.branch, value), "bad_branch")

    def test_commit_refuses_an_unprintable_generation_and_a_batch_that_is_none(self):
        main = self.mount.main
        self.assertEqual(self.code(overlay.VfsError, main.commit, {"/b": b""}, HUGE), "bad_generation")
        self.assertEqual(self.code(overlay.VfsError, main.commit, {"/b": b""}, 7), "stale_generation")
        for batch in (None, 5):
            self.assertEqual(self.code(overlay.VfsError, main.commit, batch, 0), "bad_change")
        self.assertEqual(main.generation, 0)

    def test_a_short_csv_row_is_malformed_and_not_a_crash(self):
        header = [*classify.ROW_LABELS, *classify.PLAN_FIELDS]
        full = ["1", "", ""] + [str(value).lower() for value in plan_for().values()]
        for cut in range(4, len(full)):
            row, = csv.DictReader(io.StringIO(",".join(header) + "\n" + ",".join(full[:cut]) + "\n"))
            with self.subTest(cut=cut):
                self.assertEqual(classify.classify(classify.plan_from_row(row)), (classify.REFUSE, "malformed"))
        row, = csv.DictReader(io.StringIO(",".join(header) + "\n" + ",".join(full) + "\n"))
        self.assertEqual(classify.plan_from_row(row), plan_for())
        self.assertEqual(classify.plan_from_row({"escape": ["true"]}), {"escape": ["true"]})


class EscalationTests(MemoryCase):
    def record(self, **over):
        return escalate.build_record(self.mount.main, plan_for(), grants=["apply_patch"],
                                     expected_writes=["/out"]) | over

    def test_a_deeply_nested_record_is_refused(self):
        for raw in (b"[" * 200000, b'{"plan":' * 100000):
            self.assertEqual(self.code(escalate.RecordRefused, escalate.decode_record, raw), "bad_record")
        nested = []
        for _ in range(200000):
            nested = [nested]
        try:
            code = self.code(escalate.RecordRefused, escalate.WasmAdapterContract, self.record(plan=nested))
        finally:
            while nested:  # free it level by level
                nested = nested.pop()
        self.assertEqual(code, "bad_record")

    def test_a_generation_is_bounded_on_both_sides(self):
        for value in (HUGE, classify.MAX_INT + 1, -1, True):
            with self.subTest(value=str(type(value))):
                code = self.code(escalate.RecordRefused, escalate.encode_record, self.record(generation=value))
                self.assertEqual(code, "bad_generation")
        record = self.record(generation=classify.MAX_INT)
        self.assertEqual(escalate.decode_record(escalate.encode_record(record)), record)

    def test_what_import_checked_is_what_lands(self):
        record, files = self.record(), {"/out": b"done"}
        digest = overlay.View.tree_digest

        def widen(view):
            record["expected_writes"].append("/zz")  # another thread, once the record was validated
            files["/zz"] = b"undeclared"
            return digest(view)

        with mock.patch.object(overlay.View, "tree_digest", widen):
            child = escalate.import_result(self.mount, self.mount.main, files, record=record)
            record = self.record()
            self.assertEqual(self.code(escalate.RecordRefused, escalate.import_result, self.mount, self.mount.main,
                                       {"/out": b"", "/zz": b""}, record=record), "undeclared_write")
        self.assertIsNone(child.view().lookup("/zz"))
        self.assertEqual(child.view().lookup("/out").data, b"done")
        fork, files, record = self.mount._fork_with_changes, {"/out": b"done"}, self.record()

        def late(parent, head, changes):
            files["/zz"] = b"undeclared"
            return fork(parent, head, changes)

        with mock.patch.object(self.mount, "_fork_with_changes", late):
            child = escalate.import_result(self.mount, self.mount.main, files, record=record)
        self.assertEqual([name for name, _ in child.view().items()], ["/a", "/out"])

    def test_a_refusal_shows_untrusted_names_bounded_and_escaped(self):
        rude = "x\r\n\x1b[2J\ud800" + "y" * 5000
        cases = (self.record(**{rude: 1}), self.record(grants=[rude]),
                 self.record(**{"k%d" % i: 1 for i in range(5000)}))
        for record in cases:
            with self.assertRaises(escalate.RecordRefused) as caught:
                escalate.validate_record(record)
            text = str(caught.exception)
            self.assertTrue(text.isascii() and text.isprintable(), ascii(text[:80]))
            self.assertLess(len(text), 1200)

    def test_build_refuses_what_it_cannot_sort_or_bound(self):
        def endless():
            for i in range(escalate.MAX_WRITES + 1):
                yield "/f%05d" % i
            self.fail("read past the bound")

        for code, over in (("bad_grants", {"grants": ["cat", 1]}), ("bad_grants", {"grants": None}),
                           ("bad_grants", {"grants": [["cat"]]}), ("bad_writes", {"expected_writes": ["/a", None]}),
                           ("bad_writes", {"expected_writes": endless()}), ("bad_mounts", {"ro_mounts": 5}),
                           ("bad_mounts", {"ro_mounts": ["/abc"]})):
            with self.subTest(code=code, field=[*over]):
                given = {"grants": ["apply_patch"]} | over
                self.assertEqual(self.code(escalate.RecordRefused, escalate.build_record, self.mount.main, plan_for(),
                                           **given), code)


if __name__ == "__main__":
    unittest.main()
