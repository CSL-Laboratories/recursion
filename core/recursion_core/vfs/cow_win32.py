"""Windows workspace providers. Importing this module loads no platform DLL."""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path, PureWindowsPath

from .cow_substrate import (
    CowHandle, CowRefused, CowTier, Isolation, ProbeResult, TIER_FILE_THRESHOLD, WarmPool,
    check_file_count, is_drvfs_path, resolve_confined, verify_sentinel,
)
from .guard import abandon_tree, remove_tree

FSCTL_DUPLICATE_EXTENTS_TO_FILE = 0x00098344


def _kernel():
    import ctypes
    if not (os.name == "nt" and hasattr(ctypes, "WinDLL")):
        raise CowRefused("E_COW_BACKEND_UNAVAILABLE")
    return ctypes, ctypes.WinDLL("kernel32", use_last_error=True)


def _volume(path):
    c, dll = _kernel()
    volume, kind, serial = c.create_unicode_buffer(1024), c.create_unicode_buffer(64), c.c_uint()
    if not (dll.GetVolumePathNameW(str(path), volume, len(volume))
            and dll.GetVolumeInformationW(volume, None, 0, c.byref(serial), None, None, kind, len(kind))):
        raise c.WinError(c.get_last_error())
    return kind.value, serial.value


def _duplicate(src, dest):
    c, dll = _kernel()
    import msvcrt

    class Extents(c.Structure):
        _fields_ = [("source", c.c_void_p), ("start", c.c_int64),
                    ("target", c.c_int64), ("length", c.c_int64)]

    with src.open("rb") as inp, dest.open("xb+") as out:
        size = os.fstat(inp.fileno()).st_size
        if not size:
            return
        # ReFS supports 4 KiB and 64 KiB clusters. A range may end at the final cluster.
        unit, sector, free, total = (c.c_uint() for _ in range(4))
        if not dll.GetDiskFreeSpaceW(src.absolute().anchor, c.byref(unit), c.byref(sector), c.byref(free), c.byref(total)):
            raise c.WinError(c.get_last_error())
        cluster = unit.value * sector.value
        end = (size + cluster - 1) // cluster * cluster
        out.truncate(end)
        written = c.c_uint()
        for start in range(0, end, 1 << 30):
            info = Extents(msvcrt.get_osfhandle(inp.fileno()), start, start, min(1 << 30, end - start))
            if not dll.DeviceIoControl(c.c_void_p(msvcrt.get_osfhandle(out.fileno())),
                                       FSCTL_DUPLICATE_EXTENTS_TO_FILE, c.byref(info), c.sizeof(info),
                                       None, 0, c.byref(written), None):
                raise c.WinError(c.get_last_error())
        out.truncate(size)


def _wsl(distro, *args):
    _kernel()
    import subprocess
    exe = Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"
    try:
        return subprocess.run([str(exe), "--distribution", distro, "--exec", *args],
                              capture_output=True, encoding="utf-8", errors="replace", timeout=30,
                              check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise CowRefused("E_COW_TIER_UNAVAILABLE", "WSL command") from exc


class WinWsl2VhdxOverlayBackend:
    tier = CowTier.WIN_WSL2_VHDX_OVERLAY
    verify = staticmethod(verify_sentinel)

    def __init__(self, distro_root=None, *, probe_runner=None, runner=_wsl):
        self._root, self._probe, self._run = distro_root, probe_runner, runner

    def _guest(self, src):
        path = PureWindowsPath(src)
        if self._root:
            base = PureWindowsPath(self._root)
            if not path.is_relative_to(base):
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
        match = re.fullmatch(r"\\\\(?:wsl\$|wsl\.localhost)\\([\w.-]+)", path.drive, re.I)
        if not match or ".." in path.parts:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        guest = "/" + "/".join(path.parts[1:])
        if is_drvfs_path(guest):
            raise CowRefused("E_COW_DRVFS")
        if any(c in guest for c in ",:\\\n") or guest == "/":
            raise CowRefused("E_COW_ESCAPE")
        return match[1], guest

    def probe(self, src=None):
        try:
            if src is None or is_drvfs_path(src):
                raise CowRefused("E_COW_DRVFS" if src else "E_COW_TIER_UNAVAILABLE")
            distro, path = self._guest(src)
            kind = (self._probe(src) if self._probe else
                    self._run(distro, "/usr/bin/findmnt", "-n", "-o", "FSTYPE", "-T", path))
            if kind is True:
                kind = "ext4"
            if kind != "ext4":
                raise CowRefused("E_COW_DRVFS" if kind in ("drvfs", "9p") else "E_COW_TIER_UNAVAILABLE")
            return ProbeResult(self.tier, True, "win32", kind, True)
        except (CowRefused, OSError) as exc:
            return ProbeResult(self.tier, False, "win32", "", True,
                               reason_code=getattr(exc, "code", "E_COW_TIER_UNAVAILABLE"))

    def provision(self, src, n_files):
        result = self.probe(src)
        if not result.available:
            raise CowRefused(result.reason_code)
        distro, lower = self._guest(src)
        root = self._run(distro, "/usr/bin/mktemp", "-d", "/tmp/recursion.XXXXXXXXXX")
        if not re.fullmatch(r"/tmp/recursion\.[A-Za-z0-9]{10}", root):
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        local = Path(PureWindowsPath(src).anchor) / root.lstrip("/")
        merged = root + "/merged"
        opts = f"userxattr,lowerdir={lower},upperdir={root}/upper,workdir={root}/work"
        mounting = False
        try:
            self._run(distro, "/bin/mkdir", root + "/upper", root + "/work", merged)
            mounting = True
            self._run(distro, "/bin/mount", "-i", "-t", "overlay", "overlay", "-o", opts, merged)
        except BaseException as exc:
            try:
                if mounting:  # a timeout or an interrupt can follow a mount that landed
                    self._detach_failed_mount(distro, merged)
            except BaseException:
                exc.add_note(f"could not confirm overlay detached at {distro}:{merged}")
            else:
                abandon_tree(local, exc)
            raise
        return CowHandle(self.tier, src, local / "merged", Isolation.ADVERSARIAL, n_files,
                         meta={"distro": distro, "merged": merged}, _backend=self)

    def _detach_failed_mount(self, distro, merged):
        try:
            self._run(distro, "/bin/umount", merged)
        except (CowRefused, OSError):
            # If mount never landed, rmdir removes the empty target. A live mount returns EBUSY.
            self._run(distro, "/bin/rmdir", merged)

    def release(self, h):
        if not h._detached:  # a retry after a failed removal must not unmount again
            self._run(h.meta["distro"], "/bin/umount", h.meta["merged"])
            h._detached = True
        remove_tree(h.workspace.parent)


class WinDevDriveRefsPoolBackend:
    tier = CowTier.WIN_DEVDRIVE_REFS_POOL
    verify = staticmethod(verify_sentinel)

    def __init__(self, pool_root=None, *, volume_inspector=_volume, duplicate_fn=_duplicate):
        self._root = Path(pool_root) if pool_root is not None else None
        self._volume, self._duplicate = volume_inspector, duplicate_fn
        self._pool = WarmPool()

    def probe(self, src=None):
        try:
            if not src or is_drvfs_path(src):
                raise CowRefused("E_COW_DRVFS" if src else "E_COW_TIER_UNAVAILABLE")
            if PureWindowsPath(src).drive.startswith("\\\\"):
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
            kind, dev = self._volume(src)
            if kind.lower() != "refs":
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
            if self._volume(self._root or src.parent)[1] != dev:
                raise CowRefused("E_COW_CROSS_VOLUME")
            return ProbeResult(self.tier, True, "win32", kind, True, self._pool.count(src))
        except (CowRefused, OSError) as exc:
            return ProbeResult(self.tier, False, "win32", "", True,
                               reason_code=getattr(exc, "code", "E_COW_TIER_UNAVAILABLE"))

    def _make(self, src, n_files, limit=None):
        if src.is_symlink() or not src.is_dir():
            raise CowRefused("E_COW_ESCAPE")
        root = Path(tempfile.mkdtemp(dir=self._root or src.parent))
        try:
            if root.resolve().is_relative_to(src.resolve()):
                raise CowRefused("E_COW_ESCAPE")
            def fail(exc):
                raise exc
            found = 0
            for parent, dirs, files in os.walk(src, onerror=fail):
                rel = Path(parent).relative_to(src)
                for name in dirs:
                    resolve_confined(src, rel / name)
                    (root / rel / name).mkdir()
                found += len(files)
                if limit is not None and found > limit:  # the declared count is only the caller's word
                    raise CowRefused("E_COW_COLD_REFS")
                for name in files:
                    path = resolve_confined(src, rel / name)
                    self._duplicate(path, root / rel / name)
        except BaseException as exc:
            abandon_tree(root, exc)
            if isinstance(exc, OSError):
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "extent duplication failed") from exc
            raise
        return CowHandle(self.tier, src, root, Isolation.ADVERSARIAL, n_files, _backend=self)

    def warm(self, src, n_files):
        check_file_count(n_files)
        result = self.probe(src)
        if not result.available:
            raise CowRefused(result.reason_code)
        self._pool.put(self._make(src, n_files))

    def provision(self, src, n_files):
        check_file_count(n_files)
        result = self.probe(src)
        if not result.available:
            raise CowRefused(result.reason_code)
        slot = self._pool.take(src, n_files)
        if slot is not None:
            return slot
        if n_files > TIER_FILE_THRESHOLD:
            raise CowRefused("E_COW_COLD_REFS")
        return self._make(src, n_files, TIER_FILE_THRESHOLD)

    def release(self, h):
        remove_tree(h.workspace)

    def close(self):
        self._pool.close()
