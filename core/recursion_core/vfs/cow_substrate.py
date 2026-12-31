"""Fail-closed workspace selection, path confinement and clone verification."""
from __future__ import annotations

import enum
import errno
import hmac
import ntpath
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .names import is_device

TIER_FILE_THRESHOLD: int = 5000
MAX_FILE_COUNT: int = 1 << 62
_AUDIT_KEY = secrets.token_bytes(32)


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
    _lock: Any = field(default_factory=threading.RLock, init=False, repr=False, compare=False)
    _issued: Any = field(default=None, init=False, repr=False, compare=False)
    _releasing: bool = field(default=False, init=False, repr=False, compare=False)
    _detached: bool = field(default=False, init=False, repr=False, compare=False)

    def __post_init__(self):
        self._issued = self.workspace, dict(self.meta)

    def release(self):
        with self._lock:
            if self.released or self._releasing:  # a backend callback may release again
                return
            if self._backend is None:
                raise CowRefused("E_COW_BACKEND_UNAVAILABLE")
            # A backend deletes what these name, so only the values it issued count.
            self.workspace, self.meta = self._issued[0], {**self.meta, **self._issued[1]}
            self._releasing = True
            try:
                self._backend.release(self)
            finally:
                self._releasing = False
            self.released, self.state = True, CowState.RELEASE


class CowBackend(Protocol):
    tier: CowTier

    def probe(self, src: Path | None = None) -> ProbeResult: ...
    def provision(self, src: Path, n_files: int) -> CowHandle: ...
    def verify(self, h: CowHandle) -> None: ...
    def release(self, h: CowHandle) -> None: ...


def _is_count(n_files):
    return type(n_files) is int and 0 <= n_files <= MAX_FILE_COUNT


def check_file_count(n_files):
    """Refuse a count that is not exactly a bounded, non-negative ``int``."""
    if not _is_count(n_files):
        raise CowRefused("E_COW_TIER_UNAVAILABLE", "invalid file count")


class WarmPool:
    """Warm slots by ``(src, n_files)``. A closed pool retains only failed releases for retry."""

    def __init__(self):
        self._slots, self._lock, self._closed = defaultdict(deque), threading.Lock(), False

    def put(self, slot):
        with self._lock:
            if not self._closed:
                self._slots[slot.src, slot.n_files].append(slot)
                return
        self._release(slot)
        raise CowRefused("E_COW_TIER_UNAVAILABLE", "the pool is closed")

    def _release(self, slot):
        try:
            slot.release()
        except BaseException:
            with self._lock:
                self._slots[slot.src, slot.n_files].append(slot)
            raise

    def take(self, src, n_files):
        with self._lock:
            queue = None if self._closed else self._slots.get((src, n_files))
            return queue.popleft() if queue else None

    def count(self, src=None):
        with self._lock:
            return 0 if self._closed else sum(len(q) for (path, _), q in self._slots.items() if src in (None, path))

    def close(self):
        """Release every slot, then raise the first failure. A failed slot stays for the next close."""
        with self._lock:
            self._closed = True
            slots = [slot for queue in self._slots.values() for slot in queue]
            self._slots.clear()
        failure = None
        for slot in slots:
            try:
                self._release(slot)
            except BaseException as exc:
                if failure is None or isinstance(failure, Exception) and not isinstance(exc, Exception):
                    failure = exc
        if failure is not None:
            raise failure


def _drvfs_text(text):
    return re.match(r"^/mnt/[a-z](?:/|$)", text.replace("\\", "/"), re.I | re.ASCII) is not None


def is_drvfs_path(src: Path | str) -> bool:
    if _drvfs_text(os.fspath(src)):
        return True
    if sys.platform.startswith("linux"):
        from .cow_linux import filesystem
        # A link can hide the mount, and a virtiofs drive mount has no drvfs or 9p magic.
        return (filesystem(Path(src)) in ("drvfs", "9p")
                or os.path.lexists(src) and _drvfs_text(os.path.realpath(src)))
    return False


def _parts(rel):
    text = os.fspath(rel) if isinstance(rel, (str, os.PathLike)) else None
    if type(text) is not str:  # bytes, or a str subclass that can answer these checks falsely
        raise CowRefused("E_COW_ESCAPE")
    text = text.replace("\\", "/")
    parts = text.split("/")
    if (not text or min(text) < " " or text.startswith("/") or ntpath.splitdrive(text)[0]
            or any(p in ("", ".", "..") or ":" in p or p.endswith((" ", ".")) or is_device(p) for p in parts)):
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


def _plain_fd(fd, blocking):
    """Hand over a regular file or a directory only: a planted FIFO or device would stall its reader."""
    try:
        kind = os.fstat(fd).st_mode
        if not stat.S_ISREG(kind) and not stat.S_ISDIR(kind):
            raise CowRefused("E_COW_ESCAPE", "not a regular file or directory")
        if blocking:
            os.set_blocking(fd, True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_confined_fd(root: Path, rel: str | Path, flags=os.O_RDONLY, mode=0o600) -> int:
    parts = _parts(rel)
    resolve_confined(root, "/".join(parts))
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if os.name != "posix" or not nofollow or not directory:
        raise CowRefused("E_COW_BACKEND_UNAVAILABLE", "descriptor-relative open unavailable")
    dirs = os.O_RDONLY | directory | nofollow
    blocking = not flags & (os.O_NONBLOCK | getattr(os, "O_PATH", 0))
    flags |= nofollow | getattr(os, "O_CLOEXEC", 0)
    if blocking:
        flags |= os.O_NONBLOCK  # a FIFO must not block the open; openat2 refuses this with O_PATH
    try:
        fd = os.open(root, dirs)
        try:
            if (sys.platform.startswith("linux") and hasattr(os, "uname")
                    and os.uname().machine in ("aarch64", "x86_64")):
                try:
                    return _plain_fd(_openat2(fd, "/".join(parts), flags, mode), blocking)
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
                    return _plain_fd(child, blocking)
                os.close(fd)
                fd = child
        finally:
            os.close(fd)
    except OSError as exc:
        raise CowRefused("E_COW_CROSS_VOLUME" if exc.errno == errno.EXDEV else "E_COW_ESCAPE") from exc


def verify_sentinel(h: CowHandle):
    name = ".cow-check-" + secrets.token_hex(16)
    leaf = resolve_confined(h.workspace, name)
    try:
        workspace, src = h.workspace.resolve(), h.src.resolve()
        if h.workspace.samefile(h.src) or workspace.is_relative_to(src) or src.is_relative_to(workspace):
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
    tier = handle = count = None

    def emit(decision, reason):
        if audit_sink is not None:
            audit_sink({
                "event": "cow.tier", "decision": decision, "tier": tier.value if tier else None,
                "reason_code": reason, "n_files": count,
                "src_digest": "sha256:" + hmac.digest(_AUDIT_KEY, os.fsencode(src), "sha256").hex(),
                "elapsed_us": (time.monotonic_ns() - started) // 1000, "os": system,
                "isolation": isolation.value,
            })

    try:
        count = n_files if _is_count(n_files) else None  # an audit event never carries an unchecked value
        if is_drvfs_path(src) or (fs_type_override or "").lower() in ("drvfs", "9p"):
            raise CowRefused("E_COW_DRVFS")
        probes = {}
        for backend in _defaults(system) if backends is None else backends:
            reported = backend.probe(src)
            if (type(reported.available) is not bool or type(reported.supports_adversarial) is not bool
                    or type(reported.warm_slots) is not int or type(reported.fs_type) is not str):
                raise CowRefused("E_COW_BACKEND_UNAVAILABLE", "malformed probe")
            if reported.fs_type.lower() in ("drvfs", "9p") or reported.reason_code == "E_COW_DRVFS":
                raise CowRefused("E_COW_DRVFS")
            if reported.tier != backend.tier or backend.tier in probes:
                raise CowRefused("E_COW_BACKEND_UNAVAILABLE", "inconsistent probe")
            probes[backend.tier] = backend, reported
        phases.append(CowState.CLASSIFY)
        check_file_count(n_files)
        order = _order(system, n_files, isolation, operator_seatbelt is True)
        phases.append(CowState.SELECT_TIER)
        for candidate in order:
            if candidate not in probes:
                continue
            tier = candidate
            backend, report = probes[tier]
            if (tier == CowTier.WIN_DEVDRIVE_REFS_POOL and n_files > TIER_FILE_THRESHOLD
                    and (fs_type_override or report.fs_type).lower() == "refs" and report.warm_slots <= 0):
                raise CowRefused("E_COW_COLD_REFS")
            if report.reason_code in ("E_COW_CROSS_VOLUME", "E_COW_ESCAPE"):
                raise CowRefused(report.reason_code)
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
        handle = backend.provision(src, n_files)
        handle._backend = backend
        if handle.tier != tier or handle.src != src or handle.n_files != n_files or handle.released:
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
        try:
            emit("refused", failure.code)
        except Exception as audit:  # the refusal, or the interrupt, still reaches the caller
            exc.add_note(f"audit sink failed: {type(audit).__name__}")
        if failure is exc or not isinstance(exc, Exception):
            raise
        raise failure from (failure.__cause__ or exc)
