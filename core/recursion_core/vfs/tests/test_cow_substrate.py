"""Cross-platform tier matrix, path confinement and workspace lifecycle."""
from __future__ import annotations

import errno
import hmac
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.vfs import cow_darwin as mac
from recursion_core.vfs import cow_linux as linux
from recursion_core.vfs import cow_substrate as cow
from recursion_core.vfs import cow_win32 as win

T = cow.CowTier
ADV = cow.Isolation.ADVERSARIAL
LOCAL = cow.Isolation.NON_ADVERSARIAL
OVERLAY = T.LINUX_OVERLAY_USERXATTR
BTRFS = T.LINUX_BTRFS_SNAPSHOT
CLONE = T.DARWIN_CLONEFILE
POOL = T.DARWIN_TEMPLATE_POOL
VZ = T.DARWIN_VZ_LINUX_POOL
SEAT = T.DARWIN_SEATBELT_NONADV
WSL = T.WIN_WSL2_VHDX_OVERLAY
REFS = T.WIN_DEVDRIVE_REFS_POOL


class Fake:
    def __init__(self, tier, available=True, *, warm=1, fs=None, failure=None):
        self.tier = tier
        self.available = available
        self.warm = warm
        self.fs = fs or ("ReFS" if tier == REFS else "ext4")
        self.adv = tier not in (CLONE, POOL, SEAT)
        self.calls = []
        self.failure = failure

    def probe(self, src=None):
        self.calls.append("probe")
        return cow.ProbeResult(self.tier, self.available, "test", self.fs, self.adv, self.warm)

    def provision(self, src, n_files):
        self.calls.append("provision")
        return cow.CowHandle(self.tier, src, src.parent / "sandbox", ADV if self.adv else LOCAL, n_files)

    def verify(self, handle):
        self.calls.append(handle.state.value)
        if self.failure:
            raise self.failure

    def release(self, handle):
        self.calls.append("release")


class CowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src = self.root / "confidential"
        self.src.mkdir()
        self.file = self.src / "file"
        self.file.write_bytes(b"source")
        self.events = []

    def select(self, system, backends, n=1, isolation=ADV, **kwargs):
        return cow.select(self.src, n, isolation, platform_override=system,
                          backends=backends, audit_sink=self.events.append, **kwargs)

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(cow.CowRefused) as error:
            fn(*args, **kwargs)
        self.assertEqual(error.exception.code, code)

    def audit(self, decision, reason):
        event = self.events[-1]
        self.assertEqual(set(event), {"event", "decision", "tier", "reason_code", "n_files",
                                      "src_digest", "elapsed_us", "os", "isolation"})
        self.assertEqual(event["event"], "cow.tier")
        self.assertEqual(event["decision"], decision)
        self.assertEqual(event["reason_code"], reason)
        self.assertNotIn("confidential", repr(event))
        self.assertRegex(event["src_digest"], r"^sha256:[a-f0-9]{64}$")
        self.assertGreaterEqual(event["elapsed_us"], 0)

    def test_audit_source_digest_uses_process_key(self):
        self.assertEqual(len(cow._AUDIT_KEY), 32)
        self.select("linux", [Fake(OVERLAY)]).release()
        expected = hmac.new(cow._AUDIT_KEY, os.fsencode(self.src), "sha256").hexdigest()
        self.assertEqual(self.events[-1]["src_digest"], "sha256:" + expected)
        with mock.patch.object(cow, "_AUDIT_KEY", bytes(32)):
            self.select("linux", [Fake(OVERLAY)]).release()
        self.assertNotEqual(self.events[-1]["src_digest"], "sha256:" + expected)

    def test_symlink_escape(self):
        """AT-W30B-09. Reject path traversal, volume escape and links in any position."""
        for value in ("../file", "sub/../../file", "x\0x", "/absolute", r"\root", "Z:rel",
                      "z:/root/file", r"\\server\share", r"sub\..\file", "name:stream", "a/.. /x"):
            with self.subTest(value=value):
                self.refused("E_COW_ESCAPE", cow.resolve_confined, self.src, value)
        real = Path.lstat
        other_device = SimpleNamespace(st_mode=self.file.stat().st_mode, st_dev=self.src.stat().st_dev + 1)
        with mock.patch.object(Path, "lstat", lambda p: other_device if p == self.file else real(p)):
            self.refused("E_COW_CROSS_VOLUME", cow.resolve_confined, self.src, "file")
        try:
            (self.src / "link").symlink_to(self.root, target_is_directory=True)
            (self.src / "inner").symlink_to(self.file)
        except OSError as exc:
            if os.name != "nt":
                raise
            self.assertIsInstance(exc, OSError)
        else:
            for value in ("link", "link/confidential/file", "inner"):
                self.refused("E_COW_ESCAPE", cow.resolve_confined, self.src, value)

    def test_reparse_point(self):
        real = Path.lstat
        info = self.file.stat()
        junction = SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev, st_file_attributes=0x400)
        with mock.patch.object(Path, "lstat", lambda path: junction if path == self.file else real(path)):
            self.refused("E_COW_ESCAPE", cow.resolve_confined, self.src, "file")

    def test_confined_leaf(self):
        self.assertEqual(cow.resolve_confined(self.src, "file"), self.file)
        self.assertEqual(cow.resolve_confined(self.src, "new"), self.src / "new")
        self.refused("E_COW_ESCAPE", cow.resolve_confined, self.src, "missing/new")

    @unittest.skipUnless(os.name == "posix", "requires descriptor-relative open")
    def test_open_confined_fd(self):
        child = self.src / "sub"
        child.mkdir()
        (child / "data").write_bytes(b"123")
        fd = cow.open_confined_fd(self.src, "sub/data")
        try:
            self.assertEqual(os.read(fd, 3), b"123")
            self.assertFalse(os.get_inheritable(fd))
        finally:
            os.close(fd)
        self.refused("E_COW_ESCAPE", cow.open_confined_fd, self.src, "../data")
        (child / "link").symlink_to(self.src)
        self.refused("E_COW_ESCAPE", cow.open_confined_fd, self.src, "sub/link/file")
        with mock.patch.object(cow, "_openat2", side_effect=OSError(errno.ENOSYS, "missing")):
            fd = cow.open_confined_fd(self.src, "sub/data")
            os.close(fd)

    def test_backend_unavailable_no_silent_copy(self):
        """AT-W30B-10. An unavailable or failed tier cannot trigger another provision."""
        cases = [
            ("linux", [Fake(OVERLAY, False), Fake(BTRFS, False)], 1, "E_COW_NO_FALLBACK"),
            ("win32", [Fake(REFS, warm=0)], 5001, "E_COW_COLD_REFS"),
            ("win32", [Fake(WSL, False)], 100, "E_COW_NO_FALLBACK"),
            ("darwin", [Fake(SEAT)], 1, "E_COW_ISOLATION_MISMATCH"),
            ("darwin", [Fake(VZ, False), Fake(CLONE)], 2, "E_COW_TIER_UNAVAILABLE"),
            ("linux", [Fake(OVERLAY, fs="9p")], 1, "E_COW_DRVFS"),
            ("linux", [Fake(OVERLAY, fs="DRVFS")], 1, "E_COW_DRVFS"),
            ("other", [], 1, "E_COW_BACKEND_UNAVAILABLE"),
        ]
        for platform, providers, count, code in cases:
            with self.subTest(code=code, platform=platform):
                self.refused(code, self.select, platform, providers, count)
                self.audit("refused", code)
                for provider in providers:
                    self.assertNotIn("provision", provider.calls)
        primary = Fake(OVERLAY, failure=cow.CowRefused("E_COW_CROSS_VOLUME"))
        fallback = Fake(BTRFS)
        self.refused("E_COW_CROSS_VOLUME", self.select, "linux", [primary, fallback])
        self.audit("refused", "E_COW_CROSS_VOLUME")
        self.assertEqual(primary.calls, ["probe", "provision", "VERIFY", "release"])
        self.assertEqual(fallback.calls, ["probe"])
        self.assertEqual(len(self.events), len(cases) + 1)

    def test_probe_consistency_and_cleanup_errors(self):
        backend = Fake(OVERLAY)
        backend.probe = mock.Mock(return_value=Fake(BTRFS).probe())
        self.refused("E_COW_BACKEND_UNAVAILABLE", self.select, "linux", [backend])
        self.assertFalse(backend.calls)
        first = Fake(OVERLAY)
        self.refused("E_COW_BACKEND_UNAVAILABLE", self.select, "linux", [first, Fake(OVERLAY)])
        self.assertEqual(first.calls, ["probe"])
        failing = Fake(OVERLAY, failure=cow.CowRefused("E_COW_ESCAPE"))
        failing.release = mock.Mock(side_effect=PermissionError)
        self.refused("E_COW_BACKEND_UNAVAILABLE", self.select, "linux", [failing])
        failing.release.assert_called_once()
        self.audit("refused", "E_COW_BACKEND_UNAVAILABLE")

    def test_sentinel_write_failure_is_cleaned(self):
        workspace = self.root / "workspace"
        workspace.mkdir()
        handle = cow.CowHandle(CLONE, self.src, workspace, LOCAL, 1)
        original = Path.open

        def fail_write(path, mode):
            stream = original(path, mode)
            stream.write = mock.Mock(side_effect=OSError(errno.ENOSPC, "disk full"))
            return stream

        with mock.patch.object(Path, "open", fail_write):
            self.refused("E_COW_TIER_UNAVAILABLE", cow.verify_sentinel, handle)
        self.assertEqual(list(workspace.iterdir()), [])
        self.assertEqual(self.file.read_bytes(), b"source")

    def test_refs_cross_volume_report_survives_selection(self):
        provider = win.WinDevDriveRefsPoolBackend(
            self.root, volume_inspector=lambda p: ("ReFS", int(p == self.root)),
        )
        self.refused("E_COW_CROSS_VOLUME", self.select, "win32", [provider])
        self.audit("refused", "E_COW_CROSS_VOLUME")

    def test_drvfs_precedes_probe(self):
        for src in ("/mnt/c", "/mnt/D/private", "/MNT/z/", r"\mnt\A\path"):
            backend = Fake(OVERLAY)
            self.assertTrue(cow.is_drvfs_path(src))
            self.refused("E_COW_DRVFS", cow.select, Path(src), 1, ADV, backends=[backend],
                         audit_sink=self.events.append)
            self.audit("refused", "E_COW_DRVFS")
            self.assertFalse(backend.calls)
        for fs in ("drvfs", "9p", "DRVFS"):
            self.refused("E_COW_DRVFS", self.select, "linux", [Fake(OVERLAY)], fs_type_override=fs)
        with mock.patch.object(linux, "filesystem", return_value="ext4"):
            self.assertFalse(cow.is_drvfs_path("/mnt/case"))

    def test_select_matrix(self):
        cases = [
            ("linux", [Fake(BTRFS), Fake(OVERLAY)], 5001, ADV, OVERLAY),
            ("linux", [Fake(OVERLAY, False), Fake(BTRFS)], 1, LOCAL, BTRFS),
            ("darwin", [Fake(POOL), Fake(CLONE)], 4999, LOCAL, CLONE),
            ("darwin", [Fake(CLONE), Fake(POOL)], 5000, LOCAL, POOL),
            ("darwin", [Fake(CLONE), Fake(SEAT), Fake(VZ)], 1, ADV, VZ),
            ("darwin", [Fake(VZ), Fake(POOL)], 5000, ADV, VZ),
            ("win32", [Fake(REFS, warm=0), Fake(WSL)], 5001, ADV, WSL),
            ("win32", [Fake(REFS, warm=0), Fake(WSL, False)], 5000, ADV, REFS),
            ("win32", [Fake(REFS, warm=1)], 5001, ADV, REFS),
        ]
        for system, providers, n, isolation, expected in cases:
            with self.subTest(system=system, n=n, expected=expected):
                handle = self.select(system, providers, n, isolation)
                self.assertEqual(handle.tier, expected)
                self.assertEqual(handle.state, cow.CowState.READY)
                self.assertEqual(handle.isolation, isolation)
                self.assertEqual(handle.meta["states"], tuple(cow.CowState)[:6])
                self.audit("selected", None)
                self.assertEqual(self.events[-1]["tier"], expected.value)
                self.assertEqual(self.events[-1]["n_files"], n)
                handle.release()
                handle.release()
                self.assertTrue(handle.released)
                self.assertEqual(handle.state, cow.CowState.RELEASE)
                for provider in providers:
                    self.assertEqual(provider.calls.count("provision"), int(provider.tier == expected))
                    self.assertEqual(provider.calls.count("release"), int(provider.tier == expected))

    def test_verify_unexpected_failure(self):
        backend = Fake(OVERLAY, failure=OSError("untrusted detail"))
        self.refused("E_COW_BACKEND_UNAVAILABLE", self.select, "linux", [backend])
        self.audit("refused", "E_COW_BACKEND_UNAVAILABLE")
        self.assertNotIn("untrusted detail", str(self.events))
        self.assertEqual(backend.calls.count("release"), 1)

    def test_release_race(self):
        backend = Fake(OVERLAY)
        handle = self.select("linux", [backend])
        with ThreadPoolExecutor(8) as executor:
            list(executor.map(lambda _: handle.release(), range(100)))
        self.assertEqual(backend.calls.count("release"), 1)

    def test_seatbelt_operator_opt_in(self):
        seat = Fake(SEAT)
        self.refused("E_COW_TIER_UNAVAILABLE", self.select, "darwin", [seat], 5000, LOCAL)
        self.refused("E_COW_ISOLATION_MISMATCH", self.select, "darwin", [seat], operator_seatbelt=True)
        h = self.select("darwin", [seat], 5000, LOCAL, operator_seatbelt=True)
        self.assertEqual(h.tier, SEAT)
        h.release()
        self.refused("E_COW_ISOLATION_MISMATCH", mac.DarwinSeatbeltNonAdvBackend().provision,
                     self.src, 1, isolation=ADV)

    def test_sentinel_cleanup(self):
        workspace = self.root / "work"
        workspace.mkdir()
        handle = cow.CowHandle(CLONE, self.src, workspace, LOCAL, 1)
        cow.verify_sentinel(handle)
        self.assertEqual(list(workspace.iterdir()), [])
        handle.workspace = self.src
        self.refused("E_COW_ESCAPE", cow.verify_sentinel, handle)
        self.assertEqual(list(self.src.iterdir()), [self.file])

    def test_linux_statfs_magic(self):
        expected = {
            0x9123683E: "btrfs", 0x01021997: "9p", 0x53464846: "drvfs", 0x794C7630: "overlay",
            0x0000EF53: "ext4", 0x58465342: "xfs", 0x01021994: "tmpfs", 0x65735546: "fuse",
        }
        with mock.patch.object(sys, "platform", "linux"):
            for magic, name in (expected | {0xDEADBEEF: ""}).items():
                with self.subTest(magic=hex(magic)):
                    statfs = mock.Mock(return_value=magic)
                    self.assertEqual(linux.filesystem(self.root, statfs_fn=statfs), name)
                    statfs.assert_called_once_with(self.root)
            self.assertEqual(linux.filesystem(self.root, statfs_fn=mock.Mock(side_effect=OSError)), "")
        with mock.patch.object(sys, "platform", "win32"):
            self.assertEqual(linux.filesystem(self.root), "")
        if sys.platform.startswith("linux"):
            if stat := shutil.which("stat"):
                magic = int(subprocess.check_output([stat, "-f", "-c", "%t", self.root]), 16)
            else:
                magic = linux._statfs_magic(self.root)
            self.assertEqual(linux.filesystem(self.root), expected.get(magic, ""))
            self.assertEqual(linux.filesystem(self.root / "missing"), "")
            self.assertEqual(linux.filesystem(Path(str(self.root) + "\0suffix")), "")

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux")
    def test_linux_overlay_live(self):
        backend = linux.LinuxOverlayUserxattrBackend(temp_root=self.root)
        if not backend.probe(self.src).available:
            self.skipTest("overlay or unprivileged namespaces unavailable")
        try:
            h = backend.provision(self.src, 1)
        except cow.CowRefused as exc:
            if exc.code == "E_COW_TIER_UNAVAILABLE":
                self.skipTest("mount not permitted in this namespace")
            raise
        try:
            backend.verify(h)
            (h.workspace / "file").write_bytes(b"private")
            self.assertEqual(self.file.read_bytes(), b"source")
        finally:
            h.release()
        self.assertFalse(h.workspace.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux snapshot probe")
    def test_linux_btrfs_snapshot(self):
        calls = []

        def run(args):
            calls.append(args)
            if "get" in args:
                return "ro=true\n"
            if "snapshot" in args:
                Path(args[-1]).mkdir()
            if "delete" in args:
                Path(args[-1]).rmdir()

        backend = linux.LinuxBtrfsSnapshotBackend(self.root, runner=run, fs_detector=lambda p: "btrfs")
        self.assertFalse(backend.probe(self.src).available)
        backend._base(self.src).mkdir()
        h = backend.provision(self.src, 1)
        backend.verify(h)
        h.release()
        self.assertEqual([a[2] for a in calls], ["get", "snapshot", "delete"])
        self.assertFalse(h.workspace.exists())

    def test_darwin_statfs_symbol_matches_layout(self):
        import ctypes

        def statfs(path, buf):
            ctypes.memmove(ctypes.cast(buf, ctypes.c_void_p).value + 72, b"apfs", 4)
            return 0

        for machine, symbol in (("x86_64", "statfs$INODE64"), ("arm64", "statfs")):
            libc = mock.Mock(spec=[symbol])
            getattr(libc, symbol).side_effect = statfs
            with self.subTest(machine=machine), mock.patch.object(sys, "platform", "darwin"), \
                    mock.patch.object(mac.platform, "machine", return_value=machine), \
                    mock.patch.object(ctypes, "CDLL", return_value=libc):
                self.assertEqual(mac._filesystem(self.src), "apfs")
                getattr(libc, symbol).assert_called_once()

    def test_darwin_clone_cross_volume(self):
        clone = mock.Mock(side_effect=OSError(errno.EXDEV, "different volume"))
        backend = mac.DarwinClonefileBackend(fs_detector=lambda p: "apfs", clone_fn=clone, temp_root=self.root)
        with mock.patch.object(sys, "platform", "darwin"):
            self.refused("E_COW_TIER_UNAVAILABLE", backend.provision, self.src, 5000)
            clone.assert_not_called()
            self.refused("E_COW_CROSS_VOLUME", backend.provision, self.src, 4999)
            self.assertEqual(list(self.root.iterdir()), [self.src])

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS APFS")
    def test_clonefile_live(self):
        backend = mac.DarwinClonefileBackend(temp_root=self.root)
        if not backend.probe(self.src).available:
            self.skipTest("not APFS")
        h = backend.provision(self.src, 1)
        try:
            backend.verify(h)
            self.assertEqual((h.workspace / "file").read_bytes(), b"source")
            (h.workspace / "file").write_bytes(b"local")
            self.assertEqual(self.file.read_bytes(), b"source")
        finally:
            h.release()

    def test_template_pool_race(self):
        refill = mock.Mock()
        backend = mac.DarwinTemplatePoolBackend(
            fs_detector=lambda _: "apfs", temp_root=self.root,
            clone_fn=lambda src, dst: dst.mkdir(), refill_hook=refill,
        )
        with mock.patch.object(sys, "platform", "darwin"):
            for _ in range(8):
                backend.warm(self.src, 5000)
            self.assertEqual(backend.probe(self.src).warm_slots, 8)
            with ThreadPoolExecutor(4) as pool:
                handles = list(pool.map(lambda _: backend.provision(self.src, 5000), range(8)))
            self.assertEqual(len({h.workspace for h in handles}), 8)
            self.assertEqual(refill.call_count, 8)
            self.refused("E_COW_TIER_UNAVAILABLE", backend.provision, self.src, 5000)
            for slot in handles:
                slot.release()
            backend.warm(self.src, 5000)
            backend.close()
            self.assertEqual(list(self.root.iterdir()), [self.src])

    def test_vz_restrictions(self):
        self.assertEqual(mac.MACOS_GUEST_SLA_MAX, 2)
        for config in (
            {"workspace_device": "virtio-fs"},
            {"seccomp_denials": {"io_uring_setup"}},
            {"seccomp_denials": {"socket(AF_VSOCK)"}},
            {"cloud_relay": True},
            {"guest_os": "macos", "macos_guests": 3},
            {"macos_guests": 3},
            {"helper_path": self.src / "absent"},
        ):
            with self.subTest(config=config), mock.patch.object(sys, "platform", "darwin"):
                backend = mac.DarwinVzLinuxPoolBackend(**({"helper_path": sys.executable} | config))
                self.assertFalse(backend.probe().available)
                self.refused("E_COW_TIER_UNAVAILABLE", backend.provision, self.src, 1)

    def test_guest_lease_verification(self):
        run = mock.Mock(side_effect=["lease001", "isolated", "released"])
        backend = mac.DarwinVzLinuxPoolBackend(sys.executable, runner=run)
        with mock.patch.object(sys, "platform", "darwin"):
            h = self.select("darwin", [backend])
            self.assertEqual(h.tier, VZ)
            h.release()
        args = [c.args[0] for c in run.call_args_list]
        self.assertEqual([a[1] for a in args], ["acquire", "verify-sentinel", "release"])
        for requirement in ("virtio-blk", "--offline", *mac.GUEST_DENIALS):
            self.assertIn(requirement, args[0])

    def test_wsl_distro_paths(self):
        backend = win.WinWsl2VhdxOverlayBackend(probe_runner=lambda path: "ext4")
        for path in (r"\\wsl$\Distro\home\workspace", r"\\wsl.localhost\Distro\home\workspace"):
            self.assertTrue(backend.probe(Path(path)).available)
        for path in ("/mnt/c/tree", r"\\wsl$\Distro\mnt\D\work"):
            self.refused("E_COW_DRVFS", backend.provision, Path(path), 1)
        self.assertFalse(backend.probe(Path(r"\\server\share\work")).available)
        self.assertFalse(backend.probe(Path("C:/tree")).available)

    def test_refs_pool_cross_volume(self):
        backend = win.WinDevDriveRefsPoolBackend(
            self.root, volume_inspector=lambda p: ("ReFS", 2 if p == self.src else 3),
        )
        self.refused("E_COW_CROSS_VOLUME", backend.provision, self.src, 1)

    def test_refs_pool_warm_and_cold(self):
        self.assertEqual(win.FSCTL_DUPLICATE_EXTENTS_TO_FILE, 0x00098344)
        duplicate = mock.Mock(side_effect=lambda src, dst: dst.touch())
        backend = win.WinDevDriveRefsPoolBackend(self.root, volume_inspector=lambda _: ("ReFS", 1),
                                                  duplicate_fn=duplicate)
        self.refused("E_COW_COLD_REFS", backend.provision, self.src, 5001)
        duplicate.assert_not_called()
        h = backend.provision(self.src, 5000)
        h.release()
        backend.warm(self.src, 5001)
        self.assertEqual(backend.probe(self.src).warm_slots, 1)
        duplicate.reset_mock()
        h = backend.provision(self.src, 5001)
        duplicate.assert_not_called()
        self.assertEqual(backend.probe(self.src).warm_slots, 0)
        backend.verify(h)
        h.release()
        self.assertFalse(h.workspace.exists())


if __name__ == "__main__":
    unittest.main()
