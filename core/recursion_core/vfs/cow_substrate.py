"""Fail-closed workspace selection, path confinement and clone verification."""
from __future__ import annotations

import enum
import errno
import hmac
import ntpath
import os
import re
import stat
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ._cow_pool import _WarmPool, _pool_source, _visit_source, source_tree_fingerprint

TIER_FILE_THRESHOLD: int = 5000
_AUDIT_KEY = os.urandom(32)


class CowTier(str, enum.Enum):
    LINUX_OVERLAY_USERXATTR = "linux.overlay.userxattr"
    LINUX_BTRFS_SNAPSHOT = "linux.btrfs.snapshot"
    DARWIN_CLONEFILE = "darwin.apfs.clonefile"
    DARWIN_TEMPLATE_POOL = "darwin.apfs.template_pool"
    DARWIN_VZ_LINUX_POOL = "darwin.vz.linux_pool"
    DARWIN_SEATBELT_NONADV = "darwin.seatbelt.non_adversarial"
    WIN_WSL2_VHDX_OVERLAY = "win.wsl2.vhdx.overlay"
    WIN_DEVDRIVE_REFS_POOL = "win.devdrive.refs.pool"


class Isolation(str, enum.Enum):
    ADVERSARIAL = "adversarial"
    NON_ADVERSARIAL = "non_adversarial"


class CowState(str, enum.Enum):
    PROBE = "PROBE"
    CLASSIFY = "CLASSIFY"
    SELECT_TIER = "SELECT_TIER"
    PROVISION = "PROVISION"
    VERIFY = "VERIFY"
    READY = "READY"
    RELEASE = "RELEASE"
    REFUSED = "REFUSED"


class CowRefused(RuntimeError):
    def __init__(self, code: str, detail: str = "", tier: str | None = None):
        self.code, self.detail, self.tier = code, detail, tier
        super().__init__(code, detail)


@dataclass(frozen=True)
class ProbeResult:
    tier: CowTier
    available: bool
    os_name: str
    fs_type: str
    supports_adversarial: bool
    warm_slots: int = 0
    reason_code: str | None = None
    detail: str = ""


@dataclass
class CowHandle:
    tier: CowTier
    src: Path
    workspace: Path
    isolation: Isolation
    n_files: int
    state: CowState = CowState.PROVISION
    meta: dict[str, Any] = field(default_factory=dict)
    released: bool = False
    _backend: CowBackend | None = field(default=None, repr=False, compare=False)
    _lock: Any = field(default_factory=threading.Lock, init=False, repr=False, compare=False)

    def release(self):
        with self._lock:
            if self.released:
                return
            if self._backend is None:
                raise CowRefused("E_COW_BACKEND_UNAVAILABLE")
            self._backend.release(self)
            self.released, self.state = True, CowState.RELEASE


class CowBackend(Protocol):
    tier: CowTier

    def probe(self, src: Path | None = None) -> ProbeResult: ...
    def provision(self, src: Path, n_files: int) -> CowHandle: ...
    def verify(self, h: CowHandle) -> None: ...
    def release(self, h: CowHandle) -> None: ...


def is_drvfs_path(src: Path | str) -> bool:
    text = os.fspath(src).replace("\\", "/")
    if re.match(r"^/mnt/[a-z](?:/|$)", text, re.I | re.ASCII):
        return True
    if sys.platform.startswith("linux"):
        from .cow_linux import filesystem
        return filesystem(Path(src)) in ("drvfs", "9p")
    return False


def _parts(rel):
    text = os.fspath(rel).replace("\\", "/")
    parts = text.split("/")
    if (not text or "\0" in text or text.startswith("/") or ntpath.splitdrive(text)[0]
            or any(p in ("", ".", "..") or ":" in p or p.endswith((" ", ".")) for p in parts)):
        raise CowRefused("E_COW_ESCAPE")
    return parts


def _check_component(info, dev):
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise CowRefused("E_COW_ESCAPE")
    if info.st_dev != dev:
        raise CowRefused("E_COW_CROSS_VOLUME")


def resolve_confined(root: Path, rel: str | Path) -> Path:
    """Check an existing chain or a new leaf. Use open_confined_fd for descriptor access."""
    parts = _parts(rel)
    try:
        path = Path(root).absolute()
        info = path.lstat()
        _check_component(info, info.st_dev)
        if not stat.S_ISDIR(info.st_mode):
            raise CowRefused("E_COW_ESCAPE")
        base = os.path.realpath(path)
        for i, part in enumerate(parts):
            path /= part
            try:
                _check_component(path.lstat(), info.st_dev)
            except FileNotFoundError:
                if i != len(parts) - 1:
                    raise
        if os.path.commonpath([base, os.path.realpath(path)]) != base:
            raise CowRefused("E_COW_ESCAPE")
        return path
    except (OSError, ValueError) as exc:
        raise CowRefused("E_COW_ESCAPE") from exc


def _openat2(fd, rel, flags, mode):
    import ctypes
    # RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV
    how = (ctypes.c_uint64 * 3)(flags, mode if flags & os.O_CREAT else 0, 0x0D)
    call = ctypes.CDLL(None, use_errno=True).syscall
    call.restype = ctypes.c_long
    result = call(437, fd, os.fsencode(rel), ctypes.byref(how), ctypes.sizeof(how))
    if result < 0:
        raise OSError(ctypes.get_errno(), "openat2")
    return result


def _has_openat2_number():
    return (sys.platform.startswith("linux") and hasattr(os, "uname")
            and os.uname().machine in ("aarch64", "x86_64"))


def open_confined_fd(root: Path, rel: str | Path, flags=os.O_RDONLY, mode=0o600) -> int:
    parts = _parts(rel)
    resolve_confined(root, rel)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if os.name != "posix" or not nofollow or not directory:
        raise CowRefused("E_COW_BACKEND_UNAVAILABLE", "descriptor-relative open unavailable")
    dirs = os.O_RDONLY | directory | nofollow
    flags |= nofollow | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(root, dirs)
        try:
            if _has_openat2_number():
                try:
                    return _openat2(fd, "/".join(parts), flags, mode)
                except OSError as exc:
                    if exc.errno != errno.ENOSYS:
                        raise
            dev = os.fstat(fd).st_dev
            for i, part in enumerate(parts):
                final = i == len(parts) - 1
                child = os.open(part, flags if final else dirs, mode, dir_fd=fd)
                try:
                    _check_component(os.fstat(child), dev)
                except BaseException:
                    os.close(child)
                    raise
                if final:
                    return child
                os.close(fd)
                fd = child
        finally:
            os.close(fd)
    except OSError as exc:
        raise CowRefused("E_COW_CROSS_VOLUME" if exc.errno == errno.EXDEV else "E_COW_ESCAPE") from exc


def verify_sentinel(h: CowHandle):
    name = ".cow-check-" + os.urandom(16).hex()
    leaf = resolve_confined(h.workspace, name)
    try:
        if h.workspace.samefile(h.src) or h.workspace.resolve().is_relative_to(h.src.resolve()):
            raise CowRefused("E_COW_ESCAPE")
        stream = leaf.open("xb")
        try:
            with stream:
                stream.write(b"1")
            try:
                (h.src / name).lstat()
            except FileNotFoundError:
                if leaf.read_bytes() != b"1":
                    raise CowRefused("E_COW_ESCAPE")
            else:
                raise CowRefused("E_COW_ESCAPE")
        finally:
            leaf.unlink()
    except OSError as exc:
        raise CowRefused("E_COW_TIER_UNAVAILABLE", "sentinel failed") from exc


def _defaults(system):
    if system.startswith("linux"):
        from .cow_linux import LinuxBtrfsSnapshotBackend, LinuxOverlayUserxattrBackend
        return LinuxOverlayUserxattrBackend(), LinuxBtrfsSnapshotBackend()
    if system == "darwin":
        from .cow_darwin import (
            DarwinClonefileBackend, DarwinSeatbeltNonAdvBackend,
            DarwinTemplatePoolBackend, DarwinVzLinuxPoolBackend,
        )
        return (DarwinClonefileBackend(), DarwinTemplatePoolBackend(),
                DarwinVzLinuxPoolBackend(), DarwinSeatbeltNonAdvBackend())
    if system.startswith("win"):
        from .cow_win32 import WinDevDriveRefsPoolBackend, WinWsl2VhdxOverlayBackend
        return WinWsl2VhdxOverlayBackend(), WinDevDriveRefsPoolBackend()
    return ()


def _order(system, n_files, isolation, seatbelt):
    if system.startswith("linux"):
        return [CowTier.LINUX_OVERLAY_USERXATTR, CowTier.LINUX_BTRFS_SNAPSHOT]
    if system.startswith("win"):
        return [CowTier.WIN_WSL2_VHDX_OVERLAY, CowTier.WIN_DEVDRIVE_REFS_POOL]
    if system == "darwin":
        if isolation is Isolation.ADVERSARIAL:
            return [CowTier.DARWIN_VZ_LINUX_POOL]
        primary = CowTier.DARWIN_CLONEFILE if n_files < TIER_FILE_THRESHOLD else CowTier.DARWIN_TEMPLATE_POOL
        return [primary, CowTier.DARWIN_SEATBELT_NONADV] if seatbelt else [primary]
    raise CowRefused("E_COW_BACKEND_UNAVAILABLE")


def select(src: Path, n_files: int, isolation: Isolation, *, backends: Sequence[CowBackend] | None = None,
           audit_sink: Callable[[dict[str, Any]], None] | None = None, platform_override: str | None = None,
           fs_type_override: str | None = None, operator_seatbelt: bool = False) -> CowHandle:
    started = time.monotonic_ns()
    system = (platform_override or sys.platform).lower()
    src, isolation = Path(src), Isolation(isolation)
    phases = [CowState.PROBE]
    tier = handle = None

    def emit(decision, reason):
        if audit_sink is not None:
            audit_sink({
                "event": "cow.tier", "decision": decision, "tier": tier.value if tier else None,
                "reason_code": reason, "n_files": n_files,
                "src_digest": "sha256:" + hmac.digest(_AUDIT_KEY, os.fsencode(src), "sha256").hex(),
                "elapsed_us": (time.monotonic_ns() - started) // 1000, "os": system,
                "isolation": isolation.value,
            })

    try:
        if is_drvfs_path(src) or (fs_type_override or "").lower() in ("drvfs", "9p"):
            raise CowRefused("E_COW_DRVFS")
        probes = {}
        for backend in _defaults(system) if backends is None else backends:
            reported = backend.probe(src)
            if reported.fs_type.lower() in ("drvfs", "9p") or reported.reason_code == "E_COW_DRVFS":
                raise CowRefused("E_COW_DRVFS")
            if reported.tier != backend.tier or backend.tier in probes:
                raise CowRefused("E_COW_BACKEND_UNAVAILABLE", "inconsistent probe")
            probes[backend.tier] = backend, reported
        phases.append(CowState.CLASSIFY)
        if type(n_files) is not int or n_files < 0:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        order = _order(system, n_files, isolation, operator_seatbelt)
        phases.append(CowState.SELECT_TIER)
        for candidate in order:
            if candidate not in probes:
                continue
            tier = candidate
            backend, report = probes[tier]
            if report.reason_code in ("E_COW_CROSS_VOLUME", "E_COW_ESCAPE"):
                raise CowRefused(report.reason_code)
            if (tier == CowTier.WIN_DEVDRIVE_REFS_POOL and n_files > TIER_FILE_THRESHOLD
                    and (fs_type_override or report.fs_type).lower() == "refs" and report.warm_slots <= 0):
                raise CowRefused("E_COW_COLD_REFS")
            if not report.available:
                continue
            if isolation is Isolation.ADVERSARIAL and not report.supports_adversarial:
                raise CowRefused("E_COW_ISOLATION_MISMATCH")
            break
        else:
            if system == "darwin":
                if tier is None and isolation is Isolation.ADVERSARIAL and probes:
                    raise CowRefused("E_COW_ISOLATION_MISMATCH")
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
            raise CowRefused("E_COW_NO_FALLBACK")
        phases.append(CowState.PROVISION)
        requested = _pool_source(src) if isinstance(backend, _WarmPool) else src
        handle = backend.provision(requested, n_files)
        handle._backend = backend
        if handle.tier != tier or handle.src != requested or handle.n_files != n_files or handle.released:
            raise CowRefused("E_COW_BACKEND_UNAVAILABLE", "inconsistent handle")
        if isolation is Isolation.ADVERSARIAL and handle.isolation != isolation:
            raise CowRefused("E_COW_ISOLATION_MISMATCH")
        handle.isolation = isolation
        handle.state = CowState.VERIFY
        phases.append(handle.state)
        backend.verify(handle)
        handle.state = CowState.READY
        handle.meta["states"] = tuple(phases + [handle.state])
        emit("selected", None)
        return handle
    except BaseException as exc:
        failure = exc if isinstance(exc, CowRefused) else CowRefused("E_COW_BACKEND_UNAVAILABLE")
        if tier is not None:
            failure.tier = tier.value
        if handle is not None:
            try:
                handle.release()
            except Exception as cleanup:
                failure = CowRefused("E_COW_BACKEND_UNAVAILABLE", "workspace cleanup failed", failure.tier)
                failure.__cause__ = cleanup
            handle.state = CowState.REFUSED
        emit("refused", failure.code)
        if failure is exc or not isinstance(exc, Exception):
            raise
        raise failure from (failure.__cause__ or exc)
