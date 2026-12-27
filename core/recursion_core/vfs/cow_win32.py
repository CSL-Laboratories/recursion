"""Windows workspace providers. Importing this module loads no platform DLL."""
from __future__ import annotations

import functools
import os
import re
import stat
from pathlib import Path, PureWindowsPath

from .cow_substrate import (
    CowHandle, CowRefused, CowTier, Isolation, ProbeResult, TIER_FILE_THRESHOLD,
    _WarmPool, _pool_source, _visit_source, is_drvfs_path, verify_sentinel,
)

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


def _open_source(path):
    """Open the entry itself. Keep it pinned until the CRT descriptor closes."""
    c, dll = _kernel()
    import msvcrt

    if "\0" in str(path) or (hasattr(os.path, "isreserved") and os.path.isreserved(path)):
        raise CowRefused("E_COW_ESCAPE")
    create = dll.CreateFileW
    create.argtypes = [c.c_wchar_p, c.c_uint32, c.c_uint32, c.c_void_p, c.c_uint32, c.c_uint32, c.c_void_p]
    create.restype = c.c_void_p
    # GENERIC_READ, share read/write, OPEN_EXISTING, OPEN_REPARSE_POINT | BACKUP_SEMANTICS.
    handle = create(str(path), 0x80000000, 3, None, 3, 0x00200000 | 0x02000000, None)
    if handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        dll.CloseHandle(c.c_void_p(handle))
        raise


@functools.cache
def _basic_info_api():
    c, dll = _kernel()

    class FileBasicInfo(c.Structure):
        _fields_ = [("CreationTime", c.c_int64), ("LastAccessTime", c.c_int64),
                    ("LastWriteTime", c.c_int64), ("ChangeTime", c.c_int64),
                    ("FileAttributes", c.c_uint32)]

    query = dll.GetFileInformationByHandleEx
    query.argtypes = [c.c_void_p, c.c_int, c.POINTER(FileBasicInfo), c.c_uint32]
    query.restype = c.c_int
    return query, FileBasicInfo, c.sizeof(FileBasicInfo)


def _change_time_ns(fd, fallback):
    """Windows st_ctime can be creation time. Query the pinned handle instead."""
    try:
        import msvcrt

        query, basic, size = _basic_info_api()
        info = basic()
        if query(msvcrt.get_osfhandle(fd), 0, info, size):
            return info.ChangeTime * 100
    except (AttributeError, ImportError, OSError):
        pass
    return fallback


def _duplicate(src, dest, fd):
    c, dll = _kernel()
    import msvcrt

    class Extents(c.Structure):
        _fields_ = [("source", c.c_void_p), ("start", c.c_int64),
                    ("target", c.c_int64), ("length", c.c_int64)]

    with dest.open("xb+") as out:
        size = os.fstat(fd).st_size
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
            info = Extents(msvcrt.get_osfhandle(fd), start, start, min(1 << 30, end - start))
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
                              capture_output=True, text=True, timeout=30, check=True).stdout.strip()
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
        try:
            self._run(distro, "/bin/mkdir", root + "/upper", root + "/work", merged)
            self._run(distro, "/bin/mount", "-i", "-t", "overlay", "overlay", "-o", opts, merged)
        except BaseException:
            for name in ("merged", "work", "upper"):
                if (local / name).exists():
                    (local / name).rmdir()
            local.rmdir()
            raise
        return CowHandle(self.tier, src, local / "merged", Isolation.ADVERSARIAL, n_files,
                         meta={"distro": distro, "merged": merged}, _backend=self)

    def release(self, h):
        import shutil
        self._run(h.meta["distro"], "/bin/umount", h.meta["merged"])
        shutil.rmtree(h.workspace.parent)


class WinDevDriveRefsPoolBackend(_WarmPool):
    tier = CowTier.WIN_DEVDRIVE_REFS_POOL
    verify = staticmethod(verify_sentinel)

    def __init__(self, pool_root=None, *, volume_inspector=_volume, duplicate_fn=None,
                 verify_clone: bool | None = None):
        super().__init__()
        self._verify_clone = (duplicate_fn is None) if verify_clone is None else verify_clone
        self._root = Path(pool_root) if pool_root is not None else None
        self._volume, self._duplicate = volume_inspector, duplicate_fn

    def _check_volume(self, src):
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
            return kind
        except OSError as exc:
            raise CowRefused("E_COW_TIER_UNAVAILABLE") from exc

    def probe(self, src=None):
        try:
            src = _pool_source(src)
            kind = self._check_volume(src)
            count = self._warm_count(src)
            return ProbeResult(self.tier, True, "win32", kind, True, count)
        except (CowRefused, OSError) as exc:
            return ProbeResult(self.tier, False, "win32", "", True,
                               reason_code=getattr(exc, "code", "E_COW_TIER_UNAVAILABLE"))

    def _make(self, src, n_files):
        import shutil
        import tempfile

        if src.is_symlink() or not src.is_dir():
            raise CowRefused("E_COW_ESCAPE")
        root = Path(tempfile.mkdtemp(dir=self._root or src.parent))
        try:
            if root.resolve().is_relative_to(src.resolve()):
                raise CowRefused("E_COW_ESCAPE")

            def copy_entry(rel, info, fd):
                try:
                    if stat.S_ISDIR(info.st_mode):
                        if rel.parts:
                            (root / rel).mkdir()
                    elif self._duplicate is None:
                        _duplicate(src / rel, root / rel, fd)
                    else:
                        self._duplicate(src / rel, root / rel)
                except OSError as exc:
                    raise CowRefused("E_COW_TIER_UNAVAILABLE", "extent duplication failed") from exc

            _visit_source(src, copy_entry, allow_in_tree_symlinks=False)
        except BaseException as exc:
            shutil.rmtree(root)
            if isinstance(exc, OSError):
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "extent duplication failed") from exc
            raise
        return CowHandle(self.tier, src, root, Isolation.ADVERSARIAL, n_files, _backend=self)

    def warm(self, src, n_files):
        src = _pool_source(src)
        self._check_volume(src)
        self._warm(src, n_files)

    def provision(self, src, n_files):
        src = _pool_source(src)
        self._check_volume(src)
        slot, snapshot = self._take_warm(src, n_files)
        if slot is not None:
            return slot
        if n_files > TIER_FILE_THRESHOLD:
            raise CowRefused("E_COW_COLD_REFS")
        return self._clone_checked(src, n_files, snapshot, enqueue=False)

    def release(self, h):
        import shutil
        shutil.rmtree(h.workspace)
