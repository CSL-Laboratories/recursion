"""Persistent least-privilege AppContainer workers in nested, non-breakaway jobs."""
from __future__ import annotations

import enum
import hashlib
import os
import re
import secrets
import threading
from contextlib import ExitStack
from dataclasses import dataclass
from typing import Protocol

from ._lpac_pool_guards import (
    ALL_APP_PACKAGES_SID,
    ALL_RESTRICTED_APP_PACKAGES_SID,
    CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT,
    CWF_CREATE_ONLY,
    EXTENDED_STARTUPINFO_PRESENT,
    EXTENSION_POINT_DISABLE_ALWAYS_ON,
    IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON,
    IMAGE_LOAD_NO_REMOTE_ALWAYS_ON,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    LPAC_MITIGATION_POLICY,
    LpacRefused,
    MAXIMUM_ALLOWED,
    POOL_JOB_LIMITS,
    PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    SLOT_JOB_LIMITS,
    STRICT_HANDLE_CHECKS_ALWAYS_ON,
    WORKER_FLAGS,
    Win32LpacBackendBase,
    _NATIVE_LOCK,
    _command,
    _limits,
    _seconds,
    _sid_under,
    _window_station_name,
)

POOL_SIZE_DEFAULT: int = 4
POOL_SIZE_MAX: int = 16
SLOT_RECYCLE_AFTER: int = 500
REQUIRED_GRANTED_MASK: int = 0x2
DEFAULT_COMMAND_TIMEOUT_S: float = 30.0
DEFAULT_CLOSE_TIMEOUT_S: float = 5.0


class SlotState(enum.Enum):
    COLD = 0
    PROVISIONING = 1
    VERIFYING = 2
    IDLE = 3
    BUSY = 4
    RECYCLING = 5
    QUARANTINED = 6
    CLOSED = 7


@dataclass
class LpacSlot:
    slot_id: int
    appcontainer_name: str
    appcontainer_sid: str = ""
    capabilities: tuple[str, ...] = ()
    pool_job: int = 0
    slot_job: int = 0
    winsta: int = 0
    desktop: int = 0
    worker_pid: int = 0
    worker_handle: int = 0
    worker_start_time: int = 0
    commands_run: int = 0
    state: SlotState = SlotState.COLD
    profile_created_count: int = 0
    winsta_name: str | None = None


class LpacBackend(Protocol):
    def create_job(self, limits: int) -> int: ...
    def create_profile(self, name: str) -> str: ...
    def create_desktop(self, slot: LpacSlot) -> tuple[int, int]: ...
    def launch(self, slot: LpacSlot, attributes: dict, flags: int) -> None: ...
    def access_check(self, slot: LpacSlot) -> tuple[bool, int]: ...
    def resume_thread(self, slot: LpacSlot) -> None: ...
    def terminate_process(self, slot: LpacSlot) -> None: ...
    def terminate_job(self, slot: LpacSlot) -> None: ...
    def dispatch(self, slot: LpacSlot, argv: tuple[str, ...]) -> object: ...
    def close(self, slots: list[LpacSlot], pool_job: int) -> None: ...


class LpacPool:
    def __init__(self, backend: LpacBackend | None = None, *, pool_size=POOL_SIZE_DEFAULT,
                 install_nonce_hex16=None, allowed_capabilities=(), capabilities=(),
                 pool_job_limits=POOL_JOB_LIMITS, slot_job_limits=SLOT_JOB_LIMITS, worker_argv=()):
        if type(pool_size) is not int or not 1 <= pool_size <= POOL_SIZE_MAX:
            raise ValueError("invalid pool size")
        nonce = secrets.token_hex(8) if install_nonce_hex16 is None else install_nonce_hex16
        if type(nonce) is not str or not re.fullmatch("[a-f0-9]{16}", nonce):
            raise ValueError("invalid install nonce")
        self._pool_limits = _limits(pool_job_limits, POOL_JOB_LIMITS)
        self._slot_limits = _limits(slot_job_limits, SLOT_JOB_LIMITS)
        self._allowed = frozenset(allowed_capabilities)
        self._requested = tuple(capabilities)
        self._check_caps(self._requested)
        self.backend = backend if backend is not None else Win32LpacBackend(worker_argv)
        pool_tag = hashlib.sha256(f"{nonce}:{secrets.token_hex(8)}".encode("ascii")).hexdigest()[:16]
        self.slots = [LpacSlot(i, f"csl.slot.{i}.{nonce}", capabilities=self._requested,
                               winsta_name=f"csl-ws-{pool_tag}-{i}")
                      for i in range(pool_size)]
        self._condition = threading.Condition(threading.Lock())
        self._pool_job, self._closed = 0, False
        self._closing = False
        self._backend_closed = False
        self._closed_done = False
        self._pool_job_creating = False
        self._deferred_close_slots: set[int] = set()
        self._pool_job_deferred = False

    def _check_caps(self, caps):
        if any(not _sid_under(s, "S-1-15-3-") or s not in self._allowed for s in caps):
            raise LpacRefused("E_LPAC_CAPABILITY_EXCESS")

    def _is_closing(self) -> bool:
        with self._condition:
            return self._closing or self._closed

    def _finish_closing_slot(self, slot: LpacSlot) -> None:
        job_to_close = 0
        with self._condition:
            if not self._backend_closed:
                slot.state = SlotState.CLOSED
                slot.pool_job = 0
                slot.worker_pid = 0
                slot.worker_start_time = 0
                self._condition.notify_all()
                return
            self._deferred_close_slots.discard(slot.slot_id)
            if self._pool_job_deferred and not self._deferred_close_slots:
                job_to_close = self._pool_job
                self._pool_job_deferred = False
        try:
            self.backend.close([slot], job_to_close)
        finally:
            with self._condition:
                slot.state = SlotState.CLOSED
                slot.pool_job = 0
                slot.worker_pid = 0
                slot.worker_start_time = 0
                self._condition.notify_all()

    def _ensure_pool_job(self) -> int:
        with self._condition:
            while self._pool_job_creating and not self._closed:
                self._condition.wait()
            if self._closed or self._closing:
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            if self._pool_job:
                return self._pool_job
            self._pool_job_creating = True
        try:
            job = self.backend.create_job(self._pool_limits)
            with self._condition:
                if not (self._closed or self._closing):
                    self._pool_job = job
                    self._pool_job_creating = False
                    self._condition.notify_all()
                    return job
            try:
                self.backend.close([], job)
            finally:
                with self._condition:
                    self._pool_job_creating = False
                    self._condition.notify_all()
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
        except BaseException:
            with self._condition:
                if self._pool_job_creating:
                    self._pool_job_creating = False
                    self._condition.notify_all()
            raise

    def provision_slot(self, slot_id=0):
        if type(slot_id) is not int or not 0 <= slot_id < len(self.slots):
            raise ValueError("invalid slot id")
        with self._condition:
            slot = self.slots[slot_id]
            while slot.state in (SlotState.PROVISIONING, SlotState.VERIFYING) and not self._closed:
                self._condition.wait()
            if self._closed or self._closing or slot.state in (SlotState.QUARANTINED, SlotState.CLOSED):
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            if slot.state is not SlotState.COLD:
                return slot
            slot.state = SlotState.PROVISIONING
        try:
            pool_job = self._ensure_pool_job()
            if self._is_closing():
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            slot.pool_job = pool_job
            slot.appcontainer_sid = self.backend.create_profile(slot.appcontainer_name)
            slot.profile_created_count += 1
            if self._is_closing():
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            slot.winsta, slot.desktop = self.backend.create_desktop(slot)
            if self._is_closing():
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            self._launch(slot)
        except BaseException:
            with self._condition:
                closing = self._closing or self._closed
                if not closing:
                    if slot.state is not SlotState.CLOSED:
                        slot.state = SlotState.QUARANTINED
                    self._condition.notify_all()
            if closing:
                self._finish_closing_slot(slot)
            raise
        with self._condition:
            if self._closing or self._closed:
                cleanup_needed = True
            else:
                slot.commands_run, slot.state = 0, SlotState.IDLE
                self._condition.notify_all()
                cleanup_needed = False
        if cleanup_needed:
            try:
                self.backend.terminate_job(slot)
            finally:
                self._finish_closing_slot(slot)
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
        return slot

    def _launch(self, slot):
        self._check_caps(slot.capabilities)
        if slot.capabilities != self._requested:
            raise LpacRefused("E_LPAC_CAPABILITY_EXCESS")
        if self._is_closing():
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
        slot.slot_job = self.backend.create_job(self._slot_limits)
        try:
            if self._is_closing():
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            attributes = {
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST: ("stdin", "stdout"),
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: LPAC_MITIGATION_POLICY,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: (slot.appcontainer_sid, slot.capabilities),
                PROC_THREAD_ATTRIBUTE_JOB_LIST: (slot.pool_job, slot.slot_job),
                PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY: PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
            }
            self.backend.launch(slot, attributes, WORKER_FLAGS)
            with self._condition:
                slot.state = SlotState.VERIFYING
                if self._closing or self._closed:
                    raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            try:
                status, granted = self.backend.access_check(slot)
            except OSError as exc:
                raise LpacRefused("E_LPAC_ACCESSCHECK") from exc
            if status is not True:
                raise LpacRefused("E_LPAC_ACCESSCHECK")
            if type(granted) is not int or granted != REQUIRED_GRANTED_MASK:
                raise LpacRefused("E_LPAC_ACCESS_MASK")
            if self._is_closing():
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            self.backend.resume_thread(slot)
        except BaseException:
            try:
                if slot.state is SlotState.VERIFYING or slot.worker_handle:
                    self.backend.terminate_process(slot)
            except OSError:
                pass  # Ending the job ends the process too; the refusal being raised is the one to report.
            finally:
                self.backend.terminate_job(slot)
            raise

    def provision(self):
        for slot in self.slots:
            self.provision_slot(slot.slot_id)
        return self

    def _abort(self, slot):
        # Called under the pool condition, once per failed worker.
        slot.state = SlotState.QUARANTINED
        self._condition.notify_all()
        self.backend.terminate_job(slot)

    def run_command(self, argv, *, timeout=0, command_timeout=None, capabilities=()):
        argv, capabilities = _command(argv), tuple(capabilities)
        self._check_caps(capabilities)
        if not set(capabilities).issubset(self._requested):
            raise LpacRefused("E_LPAC_CAPABILITY_EXCESS")
        io_timeout = command_timeout if command_timeout is not None else (timeout or DEFAULT_COMMAND_TIMEOUT_S)
        if not _seconds(io_timeout, zero=False) or not (timeout is None or _seconds(timeout, zero=True)):
            raise LpacRefused("E_LPAC_TIMEOUT", "invalid command timeout")
        timed_out = threading.Event()

        def _abort_hung_slot():
            with self._condition:
                if slot.state is SlotState.BUSY:
                    timed_out.set()
                    self._abort(slot)

        watchdog = threading.Timer(io_timeout, _abort_hung_slot)
        watchdog.daemon = True
        with self._condition:
            def settled():
                # A quarantined slot never returns, so with no other kind left there is nothing to wait for.
                return (self._closed or any(s.state is SlotState.IDLE for s in self.slots)
                        or all(s.state is SlotState.QUARANTINED for s in self.slots))
            self._condition.wait_for(settled, timeout)
            slot = None if self._closed else next((s for s in self.slots if s.state is SlotState.IDLE), None)
            if slot is None:
                raise LpacRefused("E_LPAC_POOL_EXHAUSTED")
            slot.state = SlotState.BUSY
        try:
            watchdog.start()
            try:
                result = self.backend.dispatch(slot, argv)
            finally:
                watchdog.cancel()
                # A callback already in flight must finish before slot reuse.
                watchdog.join()
        except BaseException as exc:
            with self._condition:
                if slot.state is SlotState.BUSY:
                    self._abort(slot)
                    raise
            if not isinstance(exc, Exception):
                raise  # An interrupt is the caller's own, not the hung worker's.
            raise LpacRefused("E_LPAC_TIMEOUT", "worker command timed out")
        with self._condition:
            if timed_out.is_set() or slot.state is SlotState.QUARANTINED:
                raise LpacRefused("E_LPAC_TIMEOUT", "worker command timed out")
            slot.commands_run += 1
            recycle = not self._closed and not self._closing and slot.commands_run >= SLOT_RECYCLE_AFTER
            if recycle:
                slot.state = SlotState.RECYCLING
            else:
                slot.state = SlotState.CLOSED if (self._closed or self._closing) else SlotState.IDLE
                self._condition.notify_all()
        if recycle:
            launched = False
            try:
                self.backend.terminate_job(slot)
                if not self._is_closing():
                    self._launch(slot)
                    launched = True
            except BaseException as exc:
                with self._condition:
                    closing = self._closing or self._closed
                    if not closing:
                        if slot.state is not SlotState.CLOSED:
                            slot.state = SlotState.QUARANTINED
                        self._condition.notify_all()
                if closing:
                    self._finish_closing_slot(slot)
                    if isinstance(exc, LpacRefused):
                        return result
                raise
            with self._condition:
                if self._closed or self._closing:
                    cleanup_recycle = True
                else:
                    slot.commands_run, slot.state = 0, SlotState.IDLE
                    self._condition.notify_all()
                    cleanup_recycle = False
            if cleanup_recycle:
                try:
                    if launched:
                        self.backend.terminate_job(slot)
                finally:
                    self._finish_closing_slot(slot)
        return result

    def close(self, *, timeout: float = DEFAULT_CLOSE_TIMEOUT_S):
        if not _seconds(timeout, zero=True):
            raise ValueError("invalid close timeout")
        active_states = (SlotState.PROVISIONING, SlotState.VERIFYING, SlotState.RECYCLING)
        in_flight = (SlotState.BUSY, *active_states)
        with self._condition:
            if self._closed_done:
                return
            if self._closing:
                self._condition.wait_for(lambda: self._closed_done, timeout)
                return
            self._closing = True
            self._closed = True
            self._condition.notify_all()
            try:
                self._condition.wait_for(
                    lambda: not self._pool_job_creating and all(s.state not in in_flight for s in self.slots),
                    timeout,
                )
                with ExitStack() as aborts:
                    for slot in reversed(self.slots):
                        if slot.state is SlotState.BUSY:
                            aborts.callback(self._abort, slot)
            finally:
                self._backend_closed = True
                active_ids = {s.slot_id for s in self.slots if s.state in active_states}
                settled = [s for s in self.slots if s.slot_id not in active_ids]
                defer_job = bool(active_ids) and bool(self._pool_job)
                self._deferred_close_slots = set(active_ids)
                self._pool_job_deferred = defer_job
                close_job = 0 if defer_job else self._pool_job
                try:
                    if settled or close_job or not active_ids:
                        self.backend.close(settled, close_job)
                finally:
                    for slot in settled:
                        slot.pool_job = 0
                        slot.worker_pid = 0
                        slot.worker_start_time = 0
                        if slot.state is not SlotState.QUARANTINED:
                            slot.state = SlotState.CLOSED
                    self._closed_done = True
                    self._condition.notify_all()


def _native():
    import ctypes
    if not (os.name == "nt" and hasattr(ctypes, "WinDLL")):
        raise LpacRefused("E_LPAC_PLATFORM")
    return (ctypes, *(ctypes.WinDLL(name, use_last_error=True)
                 for name in ("kernel32", "advapi32", "user32", "userenv", "secur32")))


class Win32LpacBackend(Win32LpacBackendBase):
    """Caller-supplied persistent worker uses one JSON request and response per line."""

    def __init__(self, worker_argv=()):
        super().__init__(worker_argv, native_loader=_native)


class IsolationBackendEval(Protocol):
    def available(self) -> bool: ...


class MxcEvalBackend:
    def available(self) -> bool:
        return os.name == "nt" and "mxc" in get_eval_backends()


def get_eval_backends(env=None) -> dict[str, type[IsolationBackendEval]]:
    return {"mxc": MxcEvalBackend} if (env if env is not None else os.environ).get("RECURSION_LAB_MXC") == "1" else {}
