"""Own a CSLRING2 endpoint for one plugin and one lease epoch."""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections.abc import Mapping
from dataclasses import asdict

from . import shm_ring

DETACHED = "DETACHED"
ATTACHED = "ATTACHED"
FENCED = "FENCED"

E_RING_LEASE_REFUSED = "E_RING_LEASE_REFUSED"
E_RING_FRAME_CRC = "E_RING_FRAME_CRC"
E_RING_FRAME_OVERSIZE = "E_RING_FRAME_OVERSIZE"
E_NATIVE_FORK_POISONED = "E_NATIVE_FORK_POISONED"

_FAULTS = {
    "E_RING_CRC": (E_RING_FRAME_CRC, "crc_tamper"),
    E_RING_FRAME_CRC: (E_RING_FRAME_CRC, "crc_tamper"),
    "E_RING_OVERSIZE": (E_RING_FRAME_OVERSIZE, "oversize"),
    E_RING_FRAME_OVERSIZE: (E_RING_FRAME_OVERSIZE, "oversize"),
    E_NATIVE_FORK_POISONED: (E_NATIVE_FORK_POISONED, "fork_poisoned"),
}


_HOST_LOCK = threading.RLock()


class RingHostBridgeError(RuntimeError):
    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


class _LocalLease:
    """Reserve a generation-tagged slot when the optional slab pool ships."""

    def __init__(self, epoch, pool):
        self.epoch, self.pool = epoch, pool
        self.token = secrets.token_hex(16)
        self._slot = pool.alloc() if pool is not None else None
        self.live = True

    def release(self):
        if self.live and self.pool is not None:
            self.pool.free(*self._slot)
        self.live = False


def _acquire(provider, plugin_id, epoch):
    if provider is None:
        try:
            from . import ring_lease
        except ImportError:
            ring_lease = None
        if not hasattr(ring_lease, "acquire"):
            pool = ring_lease.SlabPool(1, 1) if ring_lease is not None else None
            return _LocalLease(epoch, pool)
        provider = ring_lease
    acquire = getattr(provider, "acquire", provider)
    return acquire(plugin_id, epoch=epoch)


def _field(obj, key, default=None):
    return obj.get(key, default) if isinstance(obj, Mapping) else getattr(obj, key, default)


def _bind(lease, child_spec, ring_fd, seam_binder):
    token = _field(lease, "token", lease)
    if token is None or _field(lease, "ring_fd", ring_fd) != ring_fd:
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "invalid lease binding")
    if seam_binder is not None:
        if seam_binder(child_spec=child_spec, ring_fd=ring_fd, lease_token=token) is False:
            raise RingHostBridgeError(E_RING_LEASE_REFUSED, "seam refused binding")
        return
    if child_spec is None and ring_fd is None:
        return
    try:
        from recursion_core.hostos import preexec_seam
    except ImportError as exc:
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "preexec seam unavailable") from exc
    if type(ring_fd) is not int or ring_fd < 3 or child_spec is None:
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "incomplete child binding")
    # Use the trampoline's own decoder. Only spawn_via_trampoline may change inheritance.
    fields = dict(child_spec) if isinstance(child_spec, Mapping) else asdict(child_spec)
    if fields.pop("lease_token", token) != token:
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "wrong lease token")
    raw = json.dumps(fields, allow_nan=False).encode()
    if len(raw) > preexec_seam.SPEC_MAX_BYTES:
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "child spec too large")
    spec = preexec_seam._decode(raw)
    preexec_seam.scrub_env(spec.env)
    lease_fd = _field(lease, "fd", _field(token, "fd"))
    if ring_fd not in spec.keep_fds or (lease_fd is not None and lease_fd not in spec.keep_fds):
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "handle outside keep_fds")


class RingHostAttachment:
    def __init__(self, plugin_id=None, epoch=1, provider=None):
        self.plugin_id, self.epoch = plugin_id, epoch
        self.state, self.revoked = DETACHED, False
        self.ring = self.lease = self.descriptor = None
        self.fallback_transport = None
        self.reason = ""
        self._provider = provider
        self._lock = threading.RLock()
        self._pins = set()

    def _current(self):
        lease = self.lease
        if lease is None or lease is False or _field(lease, "granted", True) is not True:
            return False
        for key, expected in (("live", True), ("valid", True), ("expired", False), ("revoked", False)):
            value = _field(lease, key, expected)
            if (value() if callable(value) else value) != expected:
                return False
        deadline = _field(lease, "expires_at")
        return ((deadline is None or time.monotonic() < deadline)
                and _field(lease, "epoch", self.epoch) == self.epoch
                and _field(lease, "plugin_id", self.plugin_id) == self.plugin_id
                and (self.ring is None or self.ring.prod_epoch == self.ring.cons_epoch == self.epoch))

    def _check(self):
        if self.state == ATTACHED:
            try:
                if self._current():
                    return
            except Exception as exc:
                self.fence("lease_check")
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "lease check failed") from exc
            self.fence("lease_expired_or_epoch_changed")
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, f"state={self.state}")

    def _io(self, method, *args, commit_tuple):
        with self._lock:
            self._check()
            try:
                if method == "push":
                    if len(args[1]) > shm_ring.MAX_FRAME_BYTES:
                        raise RingHostBridgeError(E_RING_FRAME_OVERSIZE, "payload exceeds MAX_FRAME_BYTES")
                    shm_ring._check_seals(self.ring.seal_checker)
                frame = getattr(self.ring, method)(*args, commit_tuple=commit_tuple)
            except Exception as exc:
                # Native contract exceptions and ShmRingError share the code/detail protocol.
                code = getattr(exc, "code", None)
                if code in _FAULTS:
                    translated, reason = _FAULTS[code]
                    self.fence(reason)
                    raise RingHostBridgeError(translated, getattr(exc, "detail", str(exc))) from exc
                if (code in ("E_RING_SEAL_DRIFT", "E_RING_FRAME_CORRUPT", "E_RING_STALE_EPOCH", "E_RING_ROLLBACK",
                             "E_RING_BAD_FLAGS", "E_RING_DEAD", E_RING_LEASE_REFUSED)
                        or (self.ring is not None and getattr(self.ring, "run_state", None) == shm_ring.STATE_DEAD)):
                    self.fence(code or "ring_dead")
                raise
            if method == "pop_lease" and frame is not None:
                self._pins = {pin for pin in self._pins if pin.data is not None}
                self._pins.add(frame)
            if not self._current():
                self.fence("lease_expired_during_io")
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "lease expired during io")
            return frame

    def push(self, kind, payload, *, commit_tuple=None):
        return self._io("push", kind, payload, commit_tuple=commit_tuple)

    def pop(self, *, commit_tuple=None):
        return self._io("pop", commit_tuple=commit_tuple)

    def pop_lease(self, *, commit_tuple=None):
        return self._io("pop_lease", commit_tuple=commit_tuple)

    def _release(self):
        lease = self.lease
        if lease is None or lease is False:
            self.lease = None
            return
        methods = ("revoke", "release", "close") if self.revoked else ("release", "close", "revoke")
        for name in methods:
            callback = _field(lease, name)
            if callable(callback):
                callback()
                self.lease = None
                return
        for name in methods:
            callback = getattr(self._provider, name, None)
            if callable(callback):
                callback(lease)
                self.lease = None
                return
        self.lease = None

    def _close(self):
        first_err = None
        for pin in list(self._pins):
            try:
                pin.release()
                self._pins.discard(pin)
            except BaseException as exc:
                if first_err is None:
                    first_err = exc
        if self.ring is not None and not self._pins:
            try:
                self.ring.close()
            except BaseException as exc:
                if first_err is None:
                    first_err = exc
        if first_err is not None:
            raise first_err
        self._release()

    def fence(self, reason=""):
        with self._lock:
            if self.state == ATTACHED:
                self.state, self.revoked, self.reason = FENCED, True, reason
                self._close()

    def detach(self):
        with self._lock:
            self.state = DETACHED
            self._close()


def attach(host, *, plugin_id=None, buf=None, data_len=4 * 1024 * 1024, epoch=None,
           transport="memfd", mac_key=None, lease_provider=None, seam_binder=None,
           seal_checker=None, child_spec=None, ring_fd=None, fallback_to_pipe=False,
           descriptor=None) -> RingHostAttachment:
    """Open a fresh region or validate an existing one without resetting its cursors."""
    with _HOST_LOCK:
        previous = getattr(host, "_ring_bridge", None)
        if previous is not None and previous.state != DETACHED:
            raise RingHostBridgeError(E_RING_LEASE_REFUSED, f"state={previous.state}")
        if plugin_id is None:
            plugin_id = getattr(host, "_plugin_id", None) or getattr(host, "plugin_id", None)
        if descriptor is not None:
            shm_ring.validate_descriptor(descriptor)
            data_len, transport = descriptor["data_len"], descriptor["transport"]
            if epoch is None:
                epoch = descriptor["epoch_base"]
        epoch = max(1, int(epoch or 1))
        attachment = RingHostAttachment(plugin_id, epoch, lease_provider)
        try:
            try:
                attachment.lease = _acquire(lease_provider, plugin_id, epoch)
                if not attachment._current():
                    raise RingHostBridgeError(E_RING_LEASE_REFUSED, "lease unavailable")
            except Exception as exc:
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "acquisition refused") from exc
            existing = buf is not None and any(memoryview(buf).cast("B")[:shm_ring.CTRL_LEN])
            if descriptor is None:
                ring_id = None
                if existing:
                    # Read only the candidate id. ShmRing.attach validates the entire
                    # header against our geometry, MAC policy and epoch before use.
                    if memoryview(buf).nbytes < shm_ring.DATA_OFF:
                        raise shm_ring.ShmRingError("E_SHM_SIZE", "truncated control block")
                    ring_id = shm_ring._STATIC.unpack_from(buf)[8]
                descriptor = shm_ring.build_descriptor(
                    ring_id=ring_id, transport=transport, data_len=data_len, epoch_base=epoch,
                    mac_blake3=mac_key is not None)
            attachment.descriptor = descriptor
            options = dict(descriptor=descriptor, mac_key=mac_key, seal_checker=seal_checker, role="both")
            if existing:
                attachment.ring = shm_ring.ShmRing.attach(buf, **options)
            else:
                if (int(descriptor["epoch_base"]) != epoch
                        or descriptor["flags"]["mac_blake3"] != (mac_key is not None)):
                    raise RingHostBridgeError(E_RING_LEASE_REFUSED, "inconsistent descriptor")
                if buf is None:
                    buf = bytearray(shm_ring.DATA_OFF + data_len)
                attachment.ring = shm_ring.ShmRing.create(buf, data_len=data_len, epoch_base=epoch, **options)
            if not attachment._current():
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "stale epoch")
            try:
                _bind(attachment.lease, child_spec, ring_fd, seam_binder)
                if not attachment._current():
                    raise RingHostBridgeError(E_RING_LEASE_REFUSED, "lease expired during binding")
            except Exception as exc:
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "preexec binding refused") from exc
            current_host = getattr(host, "_ring_bridge", None)
            if current_host is not None and current_host.state != DETACHED:
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, f"state={current_host.state}")
            attachment.state = ATTACHED
            if host is not None:
                host._ring_bridge = attachment
        except BaseException as exc:
            attachment.detach()
            if getattr(exc, "code", None) != E_RING_LEASE_REFUSED:
                raise
            attachment.fallback_transport, attachment.reason = "CSLIPC01", E_RING_LEASE_REFUSED
            if host is not None:
                host._ring_bridge = attachment
            if not fallback_to_pipe:
                raise
        return attachment


def detach(host):
    with _HOST_LOCK:
        attachment = getattr(host, "_ring_bridge", None)
        if attachment is not None:
            attachment.detach()
            if getattr(host, "_ring_bridge", None) is attachment:
                host._ring_bridge = None
