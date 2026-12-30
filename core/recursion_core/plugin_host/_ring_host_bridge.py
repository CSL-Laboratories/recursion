"""Own a CSLRING2 endpoint for one plugin and one lease epoch."""

from __future__ import annotations

import json
import logging
import os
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
E_RING_PIN_LEAK = "E_RING_PIN_LEAK"
E_NATIVE_FORK_POISONED = "E_NATIVE_FORK_POISONED"

_FAULTS = {
    "E_RING_CRC": (E_RING_FRAME_CRC, "crc_tamper"),
    E_RING_FRAME_CRC: (E_RING_FRAME_CRC, "crc_tamper"),
    "E_RING_OVERSIZE": (E_RING_FRAME_OVERSIZE, "oversize"),
    E_RING_FRAME_OVERSIZE: (E_RING_FRAME_OVERSIZE, "oversize"),
    E_NATIVE_FORK_POISONED: (E_NATIVE_FORK_POISONED, "fork_poisoned"),
}


_HOST_LOCK = threading.RLock()
_PENDING_HOSTS: set[int] = set()


def _after_fork_child():
    _HOST_LOCK._at_fork_reinit()
    _PENDING_HOSTS.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_child)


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
    if type(obj) is _LocalLease:
        return getattr(obj, key, default)
    return obj.get(key, default) if isinstance(obj, Mapping) else getattr(obj, key, default)


def _bind(lease, child_spec, ring_fd, seam_binder):
    token = _field(lease, "token", lease)
    if token is None or _field(lease, "ring_fd", ring_fd) != ring_fd:
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "invalid lease binding")
    if ring_fd is not None and (type(ring_fd) is not int or ring_fd < 0):
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, "invalid ring_fd")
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
        self._next_compact = 64
        self._closing = self._in_io = self._pending_fence = False
        self._pending_close = None
        self._pending_reason = ""
        self._pending_hosts = []
        self._owner_pid = os.getpid()

    def _check_pid(self):
        if os.getpid() != self._owner_pid:
            raise RingHostBridgeError(E_NATIVE_FORK_POISONED, "inherited attachment")

    def _current(self):
        lease = self.lease
        if lease is None or lease is False or _field(lease, "granted", True) is not True:
            return False
        for key, expected in (("live", True), ("valid", True), ("expired", False), ("revoked", False)):
            value = _field(lease, key, expected)
            if (value() if callable(value) else value) is not expected:
                return False
        deadline = _field(lease, "expires_at")
        return ((deadline is None or time.monotonic() < deadline)
                and _field(lease, "epoch", self.epoch) == self.epoch
                and _field(lease, "plugin_id", self.plugin_id) == self.plugin_id
                and (self.ring is None or self.ring.prod_epoch == self.ring.cons_epoch == self.epoch))

    def _fence_preserving(self, reason, primary):
        try:
            self.fence(reason)
        except BaseException as cleanup:
            primary.add_note(f"fence cleanup failed: {type(cleanup).__name__}: {cleanup}")

    def _clear_hosts(self, hosts):
        if not hosts or self.state != DETACHED:
            return
        with _HOST_LOCK:
            for host in hosts:
                if getattr(host, "_ring_bridge", None) is self:
                    host._ring_bridge = None

    def _take_pending(self):
        pending, fenced, reason = self._pending_close, self._pending_fence, self._pending_reason
        hosts = list(self._pending_hosts)
        self._pending_close, self._pending_fence, self._pending_reason = None, False, ""
        self._pending_hosts.clear()
        return pending, fenced, reason, hosts

    def _finish_pending(self, primary=None):
        pending, fenced, reason, hosts = self._take_pending()
        if pending is None and not fenced:
            return False
        if fenced or pending == FENCED:
            try:
                self.fence(reason)
            except BaseException as cleanup:
                if primary is None:
                    raise
                primary.add_note(f"deferred fence failed: {type(cleanup).__name__}: {cleanup}")
        if pending == DETACHED:
            try:
                self.detach()
            except BaseException as cleanup:
                if primary is None:
                    raise
                primary.add_note(f"deferred detach failed: {type(cleanup).__name__}: {cleanup}")
            else:
                self._clear_hosts(hosts)
        return True

    def _check(self):
        if self.state == ATTACHED:
            try:
                if self._current():
                    return
            except Exception as exc:
                err = RingHostBridgeError(E_RING_LEASE_REFUSED, "lease check failed")
                self._fence_preserving("lease_check", err)
                raise err from exc
            err = RingHostBridgeError(E_RING_LEASE_REFUSED, "state=FENCED")
            self._fence_preserving("lease_expired_or_epoch_changed", err)
            raise err
        raise RingHostBridgeError(E_RING_LEASE_REFUSED, f"state={self.state}")

    def _io(self, method, *args, commit_tuple):
        self._check_pid()
        with self._lock:
            self._check()
            try:
                if method == "push":
                    payload = args[1]
                    if type(payload) is bytes:
                        nbytes = len(payload)
                    else:
                        with memoryview(payload) as view:
                            nbytes = view.nbytes
                    if nbytes > shm_ring.MAX_FRAME_BYTES:
                        raise RingHostBridgeError(E_RING_FRAME_OVERSIZE, "payload exceeds MAX_FRAME_BYTES")
                self._in_io = True
                try:
                    if method == "push":
                        shm_ring._check_seals(self.ring.seal_checker)
                    frame = getattr(self.ring, method)(*args, commit_tuple=commit_tuple)
                finally:
                    self._in_io = False
            except Exception as exc:
                # Native contract exceptions and ShmRingError share the code/detail protocol.
                code = getattr(exc, "code", None)
                if code in _FAULTS:
                    translated, reason = _FAULTS[code]
                    err = RingHostBridgeError(translated, getattr(exc, "detail", str(exc)))
                    pending, _, _, hosts = self._take_pending()
                    self._fence_preserving(reason, err)
                    if pending == DETACHED:
                        try:
                            self.detach()
                        except BaseException as cleanup:
                            err.add_note(f"deferred detach failed: {type(cleanup).__name__}: {cleanup}")
                        else:
                            self._clear_hosts(hosts)
                    raise err from exc
                fatal = (
                    code in ("E_RING_SEAL_DRIFT", "E_RING_FRAME_CORRUPT", "E_RING_STALE_EPOCH", "E_RING_ROLLBACK",
                             "E_RING_BAD_FLAGS", "E_RING_DEAD", E_RING_LEASE_REFUSED)
                    or (self.ring is not None and getattr(self.ring, "run_state", None) == shm_ring.STATE_DEAD)
                )
                if fatal:
                    pending, _, _, hosts = self._take_pending()
                    self._fence_preserving(code or "ring_dead", exc)
                    if pending == DETACHED:
                        try:
                            self.detach()
                        except BaseException as cleanup:
                            exc.add_note(f"deferred detach failed: {type(cleanup).__name__}: {cleanup}")
                        else:
                            self._clear_hosts(hosts)
                else:
                    self._finish_pending(exc)
                raise
            except BaseException as exc:
                self._finish_pending(exc)
                raise
            if method == "pop_lease" and frame is not None:
                if len(self._pins) >= self._next_compact:
                    self._pins = {pin for pin in self._pins if pin.data is not None}
                    self._next_compact = max(64, len(self._pins) * 2)
                self._pins.add(frame)
            if self._pending_close is not None or self._pending_fence:
                err = RingHostBridgeError(E_RING_LEASE_REFUSED, self._pending_reason or "closed during io")
                self._finish_pending(err)
                raise err
            try:
                ok = self._current()
            except Exception as exc:
                err = RingHostBridgeError(E_RING_LEASE_REFUSED, "lease check failed during io")
                self._fence_preserving("lease_check_during_io", err)
                raise err from exc
            if not ok:
                err = RingHostBridgeError(E_RING_LEASE_REFUSED, "lease expired during io")
                self._fence_preserving("lease_expired_during_io", err)
                raise err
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
        if self._closing:
            return
        self._closing = True
        try:
            first_err = leak = None
            for pin in list(self._pins):
                try:
                    pin.release()
                except BaseException as exc:
                    if getattr(exc, "code", None) != E_RING_PIN_LEAK:
                        first_err = first_err or exc
                        continue
                    leak = str(exc)  # not exc: its traceback would keep the ring and its views alive
                self._pins.discard(pin)
            if self.ring is not None and not self._pins and leak is None:
                try:
                    self.ring.close()
                except BaseException as exc:
                    if getattr(exc, "code", None) == E_RING_PIN_LEAK:
                        leak = str(exc)  # not exc: its traceback would keep the ring and its views alive
                    else:
                        first_err = first_err or exc
            if leak is not None:
                # The peer can write the pin words, and a native release or close then fails on every
                # retry. Drop the ring so that the lease is still released and the host can attach again.
                self.ring = None
                logging.getLogger(__name__).warning(
                    "%s: ring dropped, plugin=%r epoch=%s", leak, self.plugin_id, self.epoch)
            if first_err is not None:
                raise first_err
            self._release()
        finally:
            self._closing = False

    def fence(self, reason=""):
        self._check_pid()
        with self._lock:
            if self._in_io:
                self._pending_fence = True
                if reason:
                    self._pending_reason = reason
                if self._pending_close is None:
                    self._pending_close = FENCED
                return
            if self.state == ATTACHED:
                self.state, self.revoked, self.reason = FENCED, True, reason
                self._close()

    def _detach(self, host=None):
        self._check_pid()
        with self._lock:
            if self._in_io:
                self._pending_close = DETACHED
                if host is not None:
                    self._pending_hosts.append(host)
                return
            self._close()
            self.state = DETACHED

    def detach(self):
        self._detach()


def _host_active(att):
    return att is not None and (att.state != DETACHED or att.lease is not None or att._closing)


def _copy_descriptor(desc):
    out = {**desc, "flags": dict(desc["flags"])}
    if "seals" in desc:
        out["seals"] = list(desc["seals"])
    return out


def attach(host, *, plugin_id=None, buf=None, data_len=4 * 1024 * 1024, epoch=None,
           transport="memfd", mac_key=None, lease_provider=None, seam_binder=None,
           seal_checker=None, child_spec=None, ring_fd=None, fallback_to_pipe=False,
           descriptor=None) -> RingHostAttachment:
    """Open a fresh region or validate an existing one without resetting its cursors."""
    host_id = id(host) if host is not None else None
    with _HOST_LOCK:
        previous = getattr(host, "_ring_bridge", None)
        if _host_active(previous) or (host_id is not None and host_id in _PENDING_HOSTS):
            state = previous.state if previous is not None else "ATTACHING"
            raise RingHostBridgeError(E_RING_LEASE_REFUSED, f"state={state}")
        if host_id is not None:
            _PENDING_HOSTS.add(host_id)
    try:
        if plugin_id is None:
            plugin_id = getattr(host, "_plugin_id", None) or getattr(host, "plugin_id", None)
        if descriptor is not None:
            descriptor = _copy_descriptor(shm_ring.validate_descriptor(descriptor))
            data_len, transport = descriptor["data_len"], descriptor["transport"]
            if epoch is None:
                epoch = int(descriptor["epoch_base"])
        elif epoch is None:
            epoch = 1
        if type(epoch) is not int or not (0 < epoch < 1 << 64):
            raise RingHostBridgeError(E_RING_LEASE_REFUSED, "invalid epoch")
        attachment = RingHostAttachment(plugin_id, epoch, lease_provider)
        try:
            try:
                attachment.lease = _acquire(lease_provider, plugin_id, epoch)
                if not attachment._current():
                    raise RingHostBridgeError(E_RING_LEASE_REFUSED, "lease unavailable")
            except Exception as exc:
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "acquisition refused") from exc
            existing = buf is not None and any(memoryview(buf).cast("B")[:shm_ring.CTRL_LEN])
            if existing and any(memoryview(buf).cast("B")[200:208]):
                # Live and previous pin counts of an earlier consumer. Nobody here can release them.
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "region holds foreign pins")
            if descriptor is None:
                ring_id, desc_epoch = None, epoch
                if existing:
                    # Read only the candidate id and base epoch. ShmRing.attach validates the
                    # entire header against our geometry, MAC policy and epoch before use.
                    if memoryview(buf).nbytes < shm_ring.DATA_OFF:
                        raise shm_ring.ShmRingError("E_SHM_SIZE", "truncated control block")
                    hdr = shm_ring._STATIC.unpack_from(buf)
                    ring_id, desc_epoch = hdr[8], hdr[9]
                descriptor = shm_ring.build_descriptor(
                    ring_id=ring_id, transport=transport, data_len=data_len, epoch_base=desc_epoch,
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
            try:
                if not attachment._current():
                    raise RingHostBridgeError(E_RING_LEASE_REFUSED, "stale epoch")
                _bind(attachment.lease, child_spec, ring_fd, seam_binder)
                if not attachment._current():
                    raise RingHostBridgeError(E_RING_LEASE_REFUSED, "lease expired during binding")
            except Exception as exc:
                raise RingHostBridgeError(E_RING_LEASE_REFUSED, "preexec binding refused") from exc
            with _HOST_LOCK:
                current_host = getattr(host, "_ring_bridge", None)
                if _host_active(current_host):
                    raise RingHostBridgeError(E_RING_LEASE_REFUSED, f"state={current_host.state}")
                attachment.state = ATTACHED
                if host is not None:
                    host._ring_bridge = attachment
        except BaseException as exc:
            cleanup_err = None
            try:
                attachment.detach()
            except BaseException as cleanup:
                cleanup_err = cleanup
                exc.add_note(f"attachment cleanup failed: {type(cleanup).__name__}: {cleanup}")
            if cleanup_err is not None or _host_active(attachment):
                if host is not None:
                    with _HOST_LOCK:
                        if not _host_active(getattr(host, "_ring_bridge", None)):
                            host._ring_bridge = attachment
                if getattr(exc, "code", None) == E_RING_LEASE_REFUSED and fallback_to_pipe:
                    raise cleanup_err if cleanup_err is not None else exc
                raise
            if getattr(exc, "code", None) != E_RING_LEASE_REFUSED or not fallback_to_pipe:
                raise
            attachment.fallback_transport, attachment.reason = "CSLIPC01", E_RING_LEASE_REFUSED
            if host is not None:
                with _HOST_LOCK:
                    if not _host_active(getattr(host, "_ring_bridge", None)):
                        host._ring_bridge = attachment
        return attachment
    finally:
        if host_id is not None:
            with _HOST_LOCK:
                _PENDING_HOSTS.discard(host_id)


def detach(host, *, expected=None):
    with _HOST_LOCK:
        current = getattr(host, "_ring_bridge", None)
        if expected is not None:
            attachment = expected
            clear_host = current is expected
        else:
            attachment = current
            clear_host = current is not None
    if attachment is not None:
        attachment._detach(host if clear_host else None)
        if clear_host:
            with _HOST_LOCK:
                if getattr(host, "_ring_bridge", None) is attachment and attachment.state == DETACHED:
                    host._ring_bridge = None
