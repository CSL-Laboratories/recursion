"""APFS workspaces and a fail-closed host helper boundary for Linux guests."""
from __future__ import annotations

import errno
import os
import platform
import shutil
import sys
import tempfile
import threading
from collections import defaultdict, deque
from pathlib import Path

from .cow_substrate import (
    CowHandle, CowRefused, CowTier, Isolation, ProbeResult, TIER_FILE_THRESHOLD, verify_sentinel,
)

MACOS_GUEST_SLA_MAX = 2
GUEST_DENIALS = frozenset({"socket(AF_VSOCK)", "io_uring_setup"})


def _filesystem(src):
    if sys.platform != "darwin":
        return ""
    import ctypes
    libc = ctypes.CDLL("libSystem.B.dylib", use_errno=True)
    # Darwin statfs64: block sizes, five 64-bit counters, fsid, owner, type, flags, subtype.
    buf = ctypes.create_string_buffer(4096)
    statfs = getattr(libc, "statfs$INODE64") if platform.machine() == "x86_64" else libc.statfs
    if statfs(os.fsencode(src), ctypes.byref(buf)) != 0:
        return ""
    return buf.raw[72:88].split(b"\0")[0].decode("ascii", "ignore")


def _clone(src, dest):
    if sys.platform != "darwin":
        raise CowRefused("E_COW_TIER_UNAVAILABLE")
    import ctypes
    libc = ctypes.CDLL("libSystem.B.dylib", use_errno=True)
    CLONE_NOFOLLOW = 1
    if libc.clonefile(os.fsencode(src), os.fsencode(dest), CLONE_NOFOLLOW):
        raise OSError(ctypes.get_errno(), "clonefile")


class DarwinClonefileBackend:
    tier = CowTier.DARWIN_CLONEFILE
    verify = staticmethod(verify_sentinel)

    def __init__(self, *, fs_detector=_filesystem, clone_fn=_clone, temp_root=None):
        self._fs, self._clone, self._root = fs_detector, clone_fn, temp_root

    def probe(self, src=None):
        fs = self._fs(src or Path.cwd())
        ok = sys.platform == "darwin" and fs.lower() == "apfs"
        return ProbeResult(self.tier, ok, "darwin", fs, False,
                           reason_code=None if ok else "E_COW_TIER_UNAVAILABLE")

    def _make(self, src, n_files):
        if not self._probe_volume(src):
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        root = Path(tempfile.mkdtemp(dir=self._root))
        dest = root / "workspace"
        try:
            if root.resolve().is_relative_to(src.resolve()):
                raise CowRefused("E_COW_ESCAPE")
            self._clone(src, dest)
        except BaseException as exc:
            if isinstance(exc, OSError):
                code = "E_COW_CROSS_VOLUME" if exc.errno == errno.EXDEV else "E_COW_TIER_UNAVAILABLE"
                wrapped = CowRefused(code)
                wrapped.__cause__ = exc
            else:
                wrapped = exc
            try:
                shutil.rmtree(root)
            except OSError as rm_err:
                wrapped.add_note(f"cleanup failed: {rm_err}")
            raise wrapped
        return CowHandle(self.tier, src, dest, Isolation.NON_ADVERSARIAL, n_files, _backend=self)

    def _probe_volume(self, src):
        return not src.is_symlink() and src.is_dir() and DarwinClonefileBackend.probe(self, src).available

    def provision(self, src, n_files):
        if n_files >= TIER_FILE_THRESHOLD:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        return self._make(src, n_files)

    def release(self, h):
        shutil.rmtree(h.workspace.parent)


class DarwinTemplatePoolBackend(DarwinClonefileBackend):
    """The caller's refill hook schedules work outside the checkout lock."""
    tier = CowTier.DARWIN_TEMPLATE_POOL

    def __init__(self, *, refill_hook=None, **kwargs):
        super().__init__(**kwargs)
        self._slots, self._lock = defaultdict(deque), threading.Lock()
        self._refill = refill_hook
        self._closed = False
        self._failed: list[CowHandle] = []

    def warm(self, src, n_files):
        if n_files < TIER_FILE_THRESHOLD:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        with self._lock:
            if self._closed:
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "pool closed")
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

    def probe_for(self, src, n_files: int):
        return self.probe(src, n_files=n_files)

    def probe(self, src=None, *, n_files: int | None = None):
        base = super().probe(src)
        with self._lock:
            if self._closed:
                return ProbeResult(self.tier, False, "darwin", base.fs_type, False, 0,
                                   reason_code="E_COW_TIER_UNAVAILABLE")
            count = sum(
                len(q) for (path, files), q in self._slots.items()
                if src in (None, path) and (n_files is None or files == n_files)
            )
        return ProbeResult(self.tier, base.available and count > 0, "darwin", base.fs_type, False, count)

    def provision(self, src, n_files):
        with self._lock:
            queue = self._slots.get((src, n_files))
            if self._closed or n_files < TIER_FILE_THRESHOLD or not queue:
                raise CowRefused("E_COW_TIER_UNAVAILABLE")
            slot = queue.popleft()
        if self._refill:
            try:
                self._refill(src, n_files)
            except BaseException:
                slot.release()
                raise
        return slot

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


def _helper(argv):
    import subprocess
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError) as exc:
        raise CowRefused("E_COW_TIER_UNAVAILABLE", "guest helper") from exc


class DarwinVzLinuxPoolBackend:
    """The helper owns guest paths. The host only holds an opaque lease id."""
    tier = CowTier.DARWIN_VZ_LINUX_POOL

    def __init__(self, helper_path="/usr/local/libexec/recursion-vz", *, workspace_device="virtio-blk",
                 seccomp_denials=GUEST_DENIALS, cloud_relay=False, guest_os="linux",
                 macos_guests=0, runner=_helper):
        self._helper, self._run = Path(helper_path), runner
        self._device, self._denials = workspace_device, frozenset(seccomp_denials)
        self._relay, self._guest, self._mac_count = cloud_relay, guest_os, macos_guests

    def probe(self, src=None):
        ok = (sys.platform == "darwin" and self._device == "virtio-blk"
              and GUEST_DENIALS <= self._denials and self._relay is False
              and self._guest == "linux"
              and type(self._mac_count) is int and 0 <= self._mac_count <= MACOS_GUEST_SLA_MAX
              and self._helper.is_absolute() and self._helper.is_file() and os.access(self._helper, os.X_OK))
        return ProbeResult(self.tier, ok, "darwin", "virtio-blk", True,
                           reason_code=None if ok else "E_COW_TIER_UNAVAILABLE")

    def provision(self, src, n_files):
        if not self.probe(src).available:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")
        lease = self._run([str(self._helper), "acquire", "--device", "virtio-blk",
                           "--deny", "socket(AF_VSOCK)", "--deny", "io_uring_setup",
                           "--offline", "--", str(src.resolve())])
        if not lease.isascii() or not lease.isalnum() or len(lease) > 128:
            raise CowRefused("E_COW_TIER_UNAVAILABLE", "invalid guest lease")
        return CowHandle(self.tier, src, Path("/workspace"), Isolation.ADVERSARIAL, n_files,
                         meta={"lease": lease}, _backend=self)

    def verify(self, h):
        if self._run([str(self._helper), "verify-sentinel", h.meta["lease"]]) != "isolated":
            raise CowRefused("E_COW_ESCAPE")

    def release(self, h):
        self._run([str(self._helper), "release", h.meta["lease"]])


class DarwinSeatbeltNonAdvBackend(DarwinClonefileBackend):
    """Operator opt-in local clone, never an adversarial security boundary."""
    tier = CowTier.DARWIN_SEATBELT_NONADV

    def provision(self, src, n_files, *, isolation=Isolation.NON_ADVERSARIAL):
        if isolation != Isolation.NON_ADVERSARIAL:
            raise CowRefused("E_COW_ISOLATION_MISMATCH")
        return self._make(src, n_files)
