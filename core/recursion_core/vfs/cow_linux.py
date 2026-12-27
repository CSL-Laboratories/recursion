"""Linux overlay and local, pre-synchronized Btrfs snapshot backends."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from functools import cache
from pathlib import Path

from .cow_substrate import (
    CowHandle, CowRefused, CowTier, Isolation, ProbeResult, is_drvfs_path, verify_sentinel,
)

_FS_MAGIC = {
    0x9123683E: "btrfs",
    0x01021997: "9p",
    0x53464846: "drvfs",
    0x794C7630: "overlay",
    0x0000EF53: "ext4",
    0x58465342: "xfs",
    0x01021994: "tmpfs",
    0x65735546: "fuse",
}


@cache
def _bind_statfs():
    import ctypes
    statfs = ctypes.CDLL(None, use_errno=True).statfs
    statfs.argtypes = (ctypes.c_char_p, ctypes.c_void_p)
    statfs.restype = ctypes.c_int
    return statfs


def _statfs_magic(src: Path) -> int:
    import ctypes
    path = os.fsencode(src)
    if b"\0" in path:
        return 0
    statfs = _bind_statfs()
    # Reserve space for the full Linux struct statfs. Only its first long (f_type) is needed.
    buf = (ctypes.c_long * 32)()
    if statfs(path, buf) != 0:
        raise OSError(ctypes.get_errno(), "statfs", src)
    return buf[0] & 0xFFFFFFFF  # Btrfs sets the sign bit on 32-bit Linux.


def filesystem(src: Path, *, statfs_fn=None) -> str:
    if not sys.platform.startswith("linux"):
        return ""
    if statfs_fn is None:
        statfs_fn = _statfs_magic
    try:
        return _FS_MAGIC.get(statfs_fn(src), "")
    except OSError:
        return ""


def _run(argv):
    import subprocess
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError) as exc:
        raise CowRefused("E_COW_TIER_UNAVAILABLE", argv[0]) from exc


def _probe(tier, src, available):
    fs_type = filesystem(src or Path.cwd())
    if src is not None and is_drvfs_path(src):
        return ProbeResult(tier, False, "linux", fs_type, True, reason_code="E_COW_DRVFS")
    return ProbeResult(tier, available, "linux", fs_type, True,
                       reason_code=None if available else "E_COW_TIER_UNAVAILABLE")


class LinuxOverlayUserxattrBackend:
    """Mount in the worker's current mount/user namespace, never change the daemon's namespace."""

    tier = CowTier.LINUX_OVERLAY_USERXATTR
    verify = staticmethod(verify_sentinel)

    def __init__(self, *, runner=_run, temp_root=None):
        self._run, self._root = runner, temp_root

    def probe(self, src=None):
        available = False
        if sys.platform.startswith("linux"):
            try:
                switch = Path("/proc/sys/kernel/unprivileged_userns_clone")
                release = Path("/proc/sys/kernel/osrelease").read_text()
                version = tuple(map(int, release.split(".")[:2]))
                available = (version >= (5, 11) and "overlay" in Path("/proc/filesystems").read_text().split()
                             and (not switch.exists() or switch.read_text().strip() == "1"))
            except (OSError, ValueError):
                pass
        return _probe(self.tier, src, available)

    def provision(self, src, n_files):
        if is_drvfs_path(src):
            raise CowRefused("E_COW_DRVFS")
        if not self.probe(src).available:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        lower = src.resolve(strict=True)
        raw_root = Path(tempfile.mkdtemp(dir=self._root))
        merged = None
        try:
            root = raw_root.resolve()
            merged = root / "merged"
            upper, work = root / "upper", root / "work"
            if (root.is_relative_to(lower) or not lower.is_dir()
                    or any(ch in str(p) for p in (root, lower) for ch in ",:\\\n")):
                raise CowRefused("E_COW_ESCAPE")
            for folder in (upper, work, merged):
                folder.mkdir(mode=0o700)
            opts = f"userxattr,lowerdir={lower},upperdir={upper},workdir={work}"
            self._run(["/bin/mount", "-i", "-t", "overlay", "overlay", "-o", opts, str(merged)])
        except BaseException as exc:
            unmounted = True
            if merged is not None and os.path.ismount(merged):
                try:
                    self._run(["/bin/umount", "-i", str(merged)])
                except Exception as umount_err:
                    unmounted = False
                    exc.add_note(f"overlay cleanup umount failed: {umount_err}")
            if unmounted:
                try:
                    shutil.rmtree(raw_root)
                except OSError as rm_err:
                    exc.add_note(f"overlay cleanup rmtree failed: {rm_err}")
            raise
        return CowHandle(self.tier, src, merged, Isolation.ADVERSARIAL, n_files,
                         meta={"root": root, "lower": lower, "upper": upper, "work": work, "unmounted": False},
                         _backend=self)

    def release(self, h):
        if not h.meta.get("unmounted"):
            self._run(["/bin/umount", "-i", str(h.workspace)])
            h.meta["unmounted"] = True
        shutil.rmtree(h.meta["root"])


class LinuxBtrfsSnapshotBackend:
    tier = CowTier.LINUX_BTRFS_SNAPSHOT
    verify = staticmethod(verify_sentinel)

    def __init__(self, snapshot_store=None, *, runner=_run, fs_detector=filesystem):
        self.store = Path(snapshot_store) if snapshot_store is not None else None
        self._run, self._fs = runner, fs_detector

    def _base(self, src):
        import hashlib
        return self.store / hashlib.sha256(os.fsencode(src.resolve())).hexdigest()

    def probe(self, src=None):
        available = False
        if (sys.platform.startswith("linux") and self.store and src and self._fs(src) == "btrfs"
                and self._fs(self.store) == "btrfs" and not is_drvfs_path(src)):
            base = self._base(src)
            if base.is_dir() and not base.is_symlink():
                try:
                    result = self._run(["/usr/bin/btrfs", "property", "get", "-ts", str(base), "ro"])
                    available = result.strip() == "ro=true"
                except (CowRefused, OSError):
                    pass
        return _probe(self.tier, src, available)

    def provision(self, src, n_files):
        proof = self.probe(src)
        if not proof.available:
            raise CowRefused(proof.reason_code)
        root = Path(tempfile.mkdtemp(dir=self.store))
        workspace = root / "snapshot"
        try:
            self._run(["/usr/bin/btrfs", "subvolume", "snapshot", str(self._base(src)), str(workspace)])
        except BaseException as exc:
            deleted = True
            if workspace.exists():
                try:
                    self._run(["/usr/bin/btrfs", "subvolume", "delete", str(workspace)])
                except Exception as del_err:
                    deleted = False
                    exc.add_note(f"btrfs snapshot cleanup failed: {del_err}")
            if deleted:
                try:
                    root.rmdir()
                except OSError as rm_err:
                    exc.add_note(f"btrfs root cleanup failed: {rm_err}")
            raise
        return CowHandle(self.tier, src, workspace, Isolation.ADVERSARIAL, n_files,
                         meta={"deleted": False}, _backend=self)

    def release(self, h):
        if not h.meta.get("deleted"):
            self._run(["/usr/bin/btrfs", "subvolume", "delete", str(h.workspace)])
            h.meta["deleted"] = True
        h.workspace.parent.rmdir()
