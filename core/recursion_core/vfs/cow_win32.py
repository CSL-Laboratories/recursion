"""Windows workspace providers. Importing this module loads no platform DLL."""
from __future__ import annotations

import errno
import os
import re
import shutil
import tempfile
import threading
from collections import defaultdict, deque
from pathlib import Path, PureWindowsPath

from .cow_substrate import (
    CowHandle, CowRefused, CowTier, Isolation, ProbeResult, TIER_FILE_THRESHOLD,
    is_drvfs_path, resolve_confined, verify_sentinel,
)

FSCTL_DUPLICATE_EXTENTS_TO_FILE = 0x00098344


def _kernel():
    import ctypes
    if not (os.name == "nt" and hasattr(ctypes, "WinDLL")):
        raise CowRefused("E_COW_BACKEND_UNAVAILABLE")
    return ctypes, ctypes.WinDLL("kernel32", use_last_error=True)


def _win_error(c, operation):
    err = c.get_last_error()
    return c.WinError(err) if err else OSError(f"{operation} failed without an error code")


def _volume(path):
    c, dll = _kernel()
    volume, kind, serial = c.create_unicode_buffer(1024), c.create_unicode_buffer(64), c.c_uint()
    if not (dll.GetVolumePathNameW(str(path), volume, len(volume))
            and dll.GetVolumeInformationW(volume, None, 0, c.byref(serial), None, None, kind, len(kind))):
        raise _win_error(c, "volume query")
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
        # ReFS supports 4 KiB and 64 KiB clusters. Query the actual volume mount point, not drive anchor.
        vol = c.create_unicode_buffer(1024)
        if not dll.GetVolumePathNameW(str(src.absolute()), vol, len(vol)):
            raise _win_error(c, "GetVolumePathNameW")
        unit, sector, free, total = (c.c_uint() for _ in range(4))
        if not dll.GetDiskFreeSpaceW(vol.value, c.byref(unit), c.byref(sector), c.byref(free), c.byref(total)):
            raise _win_error(c, "GetDiskFreeSpaceW")
        cluster = unit.value * sector.value
        if cluster <= 0:
            raise CowRefused("E_COW_TIER_UNAVAILABLE", "invalid volume cluster size")
        end = (size + cluster - 1) // cluster * cluster
        out.truncate(end)
        written = c.c_uint()
        for start in range(0, end, 1 << 30):
            info = Extents(msvcrt.get_osfhandle(inp.fileno()), start, start, min(1 << 30, end - start))
            if not dll.DeviceIoControl(c.c_void_p(msvcrt.get_osfhandle(out.fileno())),
                                       FSCTL_DUPLICATE_EXTENTS_TO_FILE, c.byref(info), c.sizeof(info),
                                       None, 0, c.byref(written), None):
                raise _win_error(c, "DeviceIoControl")
        out.truncate(size)


def _wsl(distro, *args):
    _kernel()
    import subprocess
    exe = Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"
    try:
        return subprocess.run([str(exe), "--distribution", distro, "--exec", *args],
                              capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError) as exc:
        raise CowRefused("E_COW_TIER_UNAVAILABLE", "WSL command") from exc


class WinWsl2VhdxOverlayBackend:
    tier = CowTier.WIN_WSL2_VHDX_OVERLAY
    verify = staticmethod(verify_sentinel)

    def __init__(self, distro_root=None, *, probe_runner=None, runner=_wsl):
        self._root, self._probe, self._run = distro_root, probe_runner, runner

    def _guest(self, src):
        raw = os.fspath(src)
        if "\0" in raw or any(ord(c) < 32 or ord(c) == 127 for c in raw):
            raise CowRefused("E_COW_ESCAPE")
        path = PureWindowsPath(raw)
        if self._root:
            base = PureWindowsPath(self._root)
            if not path.is_relative_to(base):
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
        match = re.fullmatch(r"\\\\(?:wsl\$|wsl\.localhost)\\([\w.-]+)", path.drive, re.I)
        if not match or ".." in path.parts:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        parts = path.parts[1:]
        if not parts or any(not p.strip() for p in parts):
            raise CowRefused("E_COW_ESCAPE")
        guest = "/" + "/".join(parts)
        if is_drvfs_path(guest):
            raise CowRefused("E_COW_DRVFS")
        if any(c in guest for c in ",:\\\n\r") or guest == "/":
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
        except (CowRefused, OSError, ValueError) as exc:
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
        mount_attempted = False
        try:
            self._run(distro, "/bin/mkdir", root + "/upper", root + "/work", merged)
            mount_attempted = True
            self._run(distro, "/bin/mount", "-i", "-t", "overlay", "overlay", "-o", opts, merged)
        except BaseException as exc:
            if mount_attempted:
                try:
                    self._run(distro, "/bin/umount", merged)
                except Exception as umount_err:
                    exc.add_note(f"best-effort WSL umount failed: {umount_err}")
            try:
                if local.exists():
                    shutil.rmtree(local)
            except OSError as rm_err:
                exc.add_note(f"WSL cleanup failed: {rm_err}")
            raise
        return CowHandle(self.tier, src, local / "merged", Isolation.ADVERSARIAL, n_files,
                         meta={"distro": distro, "merged": merged, "unmounted": False}, _backend=self)

    def release(self, h):
        if not h.meta.get("unmounted"):
            self._run(h.meta["distro"], "/bin/umount", h.meta["merged"])
            h.meta["unmounted"] = True
        shutil.rmtree(h.workspace.parent)


class WinDevDriveRefsPoolBackend:
    tier = CowTier.WIN_DEVDRIVE_REFS_POOL
    verify = staticmethod(verify_sentinel)

    def __init__(self, pool_root=None, *, volume_inspector=_volume, duplicate_fn=_duplicate):
        self._root = Path(pool_root) if pool_root is not None else None
        self._volume, self._duplicate = volume_inspector, duplicate_fn
        self._slots, self._lock = defaultdict(deque), threading.Lock()
        self._closed = False
        self._failed: list[CowHandle] = []

    def probe_for(self, src, n_files: int):
        return self.probe(src, n_files=n_files)

    def probe(self, src=None, *, n_files: int | None = None):
        try:
            if not src or is_drvfs_path(src):
                raise CowRefused("E_COW_DRVFS" if src else "E_COW_TIER_UNAVAILABLE")
            if PureWindowsPath(src).drive.startswith("\\\\"):
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
            kind, dev = self._volume(src)
            if kind.lower() != "refs":
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
            pkind, pdev = self._volume(self._root or src.parent)
            if pkind.lower() != "refs" or pdev != dev:
                raise CowRefused("E_COW_CROSS_VOLUME")
            with self._lock:
                if self._closed:
                    raise CowRefused("E_COW_TIER_UNAVAILABLE")
                count = sum(
                    len(q) for (path, files), q in self._slots.items()
                    if path == src and (n_files is None or files == n_files)
                )
            return ProbeResult(self.tier, True, "win32", kind, True, count)
        except (CowRefused, OSError) as exc:
            return ProbeResult(self.tier, False, "win32", "", True,
                               reason_code=getattr(exc, "code", "E_COW_TIER_UNAVAILABLE"))

    def _make(self, src, n_files):
        if src.is_symlink() or not src.is_dir():
            raise CowRefused("E_COW_ESCAPE")
        root = Path(tempfile.mkdtemp(dir=self._root or src.parent))
        try:
            if root.resolve().is_relative_to(src.resolve()):
                raise CowRefused("E_COW_ESCAPE")
            def fail(exc):
                raise exc
            for parent, dirs, files in os.walk(src, onerror=fail):
                rel = Path(parent).relative_to(src)
                for name in dirs:
                    resolve_confined(src, rel / name)
                    (root / rel / name).mkdir()
                for name in files:
                    path = resolve_confined(src, rel / name)
                    self._duplicate(path, root / rel / name)
        except BaseException as exc:
            if isinstance(exc, OSError):
                code = "E_COW_CROSS_VOLUME" if exc.errno == errno.EXDEV else "E_COW_TIER_UNAVAILABLE"
                wrapped = CowRefused(code, "extent duplication failed")
                wrapped.__cause__ = exc
            else:
                wrapped = exc
            try:
                shutil.rmtree(root)
            except OSError as rm_err:
                wrapped.add_note(f"cleanup failed: {rm_err}")
            raise wrapped
        return CowHandle(self.tier, src, root, Isolation.ADVERSARIAL, n_files, _backend=self)

    def warm(self, src, n_files):
        result = self.probe(src)
        if not result.available:
            raise CowRefused(result.reason_code)
        slot = self._make(src, n_files)
        with self._lock:
            if self._closed:
                closed = True
            else:
                self._slots[src, n_files].append(slot)
                closed = False
        if closed:
            slot.release()
            raise CowRefused("E_COW_TIER_UNAVAILABLE", "pool closed")

    def provision(self, src, n_files):
        result = self.probe(src, n_files=n_files)
        if not result.available:
            raise CowRefused(result.reason_code)
        with self._lock:
            if self._closed:
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "pool closed")
            queue = self._slots.get((src, n_files))
            if queue:
                return queue.popleft()
        if n_files > TIER_FILE_THRESHOLD:
            raise CowRefused("E_COW_COLD_REFS")
        return self._make(src, n_files)

    def release(self, h):
        shutil.rmtree(h.workspace)

    def close(self):
        with self._lock:
            self._closed = True
            pending = deque(self._failed)
            self._failed = []
            for queue in self._slots.values():
                pending.extend(queue)
            self._slots = defaultdict(deque)
        still_failed: list[CowHandle] = []
        errors: list[Exception] = []
        try:
            while pending:
                # Keep the current slot queued until release finishes or records a retry.
                try:
                    pending[0].release()
                except Exception as exc:
                    still_failed.append(pending[0])
                    errors.append(exc)
                pending.popleft()
        finally:
            with self._lock:
                self._failed.extend(still_failed)
                self._failed.extend(pending)
        if errors:
            first = errors[0]
            if len(errors) > 1:
                first.add_note(f"{len(errors) - 1} additional pool release error(s)")
            raise first
