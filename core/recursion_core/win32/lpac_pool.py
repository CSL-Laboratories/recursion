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
from pathlib import PureWindowsPath
from typing import Protocol

POOL_SIZE_DEFAULT: int = 4
POOL_SIZE_MAX: int = 16
SLOT_RECYCLE_AFTER: int = 500
REQUIRED_GRANTED_MASK: int = 0x2
DEFAULT_COMMAND_TIMEOUT_S: float = 30.0
DEFAULT_CLOSE_TIMEOUT_S: float = 5.0
CWF_CREATE_ONLY = 0x00000001
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
POOL_JOB_LIMITS = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
SLOT_JOB_LIMITS = POOL_JOB_LIMITS | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = 0x00020007
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY = 0x0002000F
PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT = 1
STRICT_HANDLE_CHECKS_ALWAYS_ON = 1 << 24
EXTENSION_POINT_DISABLE_ALWAYS_ON = 1 << 32
IMAGE_LOAD_NO_REMOTE_ALWAYS_ON = 1 << 52
IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON = 1 << 56
LPAC_MITIGATION_POLICY = (STRICT_HANDLE_CHECKS_ALWAYS_ON | EXTENSION_POINT_DISABLE_ALWAYS_ON
                          | IMAGE_LOAD_NO_REMOTE_ALWAYS_ON | IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON)
CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
WORKER_FLAGS = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
ALL_APP_PACKAGES_SID = "S-1-15-2-1"
ALL_RESTRICTED_APP_PACKAGES_SID = "S-1-15-2-2"
MAXIMUM_ALLOWED = 0x02000000
_NATIVE_LOCK = threading.Lock()


class SlotState(enum.Enum):
    COLD = 0
    PROVISIONING = 1
    VERIFYING = 2
    IDLE = 3
    BUSY = 4
    RECYCLING = 5
    QUARANTINED = 6
    CLOSED = 7


class LpacRefused(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(code, detail)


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


def _window_station_name(slot: LpacSlot) -> str:
    name = slot.winsta_name
    if name is not None:
        if (not isinstance(name, str) or not name.strip() or len(name) > 240
                or any(ch in "\\/" or ord(ch) < 0x20 for ch in name)):
            raise ValueError("invalid window station name")
        return name
    tag = hashlib.sha256(slot.appcontainer_name.encode("utf-8")).hexdigest()[:16]
    return f"csl-ws-{tag}-{slot.slot_id}"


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


def _limits(flags, required):
    if (flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)
            or flags & required != required):
        raise LpacRefused("E_LPAC_JOB_BREAKAWAY")
    return flags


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
        if any(type(s) is not str or s not in self._allowed or not re.fullmatch(r"S-1-15-3-(?:[0-9]+-)*[0-9]+", s) for s in caps):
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
            self.backend.terminate_job(slot)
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
        capabilities = tuple(capabilities)
        self._check_caps(capabilities)
        if not set(capabilities).issubset(self._requested):
            raise LpacRefused("E_LPAC_CAPABILITY_EXCESS")
        io_timeout = command_timeout if command_timeout is not None else (
            timeout if timeout and timeout > 0 else DEFAULT_COMMAND_TIMEOUT_S)
        if not 0 < io_timeout <= threading.TIMEOUT_MAX:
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
            def available():
                return self._closed or any(s.state is SlotState.IDLE for s in self.slots)
            if not self._condition.wait_for(available, timeout) or self._closed:
                raise LpacRefused("E_LPAC_POOL_EXHAUSTED")
            slot = next(s for s in self.slots if s.state is SlotState.IDLE)
            slot.state = SlotState.BUSY
        try:
            watchdog.start()
            try:
                result = self.backend.dispatch(slot, tuple(argv))
            finally:
                watchdog.cancel()
                # A callback already in flight must finish before slot reuse.
                watchdog.join()
        except BaseException:
            with self._condition:
                if slot.state is SlotState.BUSY:
                    self._abort(slot)
                    raise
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
                if launched:
                    self.backend.terminate_job(slot)
                self._finish_closing_slot(slot)
        return result

    def close(self, *, timeout: float = DEFAULT_CLOSE_TIMEOUT_S):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 <= timeout <= threading.TIMEOUT_MAX:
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


class Win32LpacBackend:
    """Caller-supplied persistent worker uses one JSON request and response per line."""
    def __init__(self, worker_argv=()):
        self.c, self.k, self.a, self.u, self.env, self.lsa = _native()
        self._argv, self._workers = tuple(worker_argv), {}
        self._created_profiles: set[str] = set()
        self._lock = threading.Lock()
        for fn in (self.k.CreateJobObjectW, self.k.GetCurrentProcess, self.u.GetProcessWindowStation,
                   self.u.CreateWindowStationW, self.u.CreateDesktopW):
            fn.restype = self.c.c_void_p
        self.k.LocalFree.argtypes = [self.c.c_void_p]
        self.a.FreeSid.argtypes = [self.c.c_void_p]

    def _ok(self, value):
        if not value:
            raise self.c.WinError(self.c.get_last_error())
        return value

    def _job_info(self):
        c = self.c

        class Basic(c.Structure):
            _fields_ = [("times", c.c_int64 * 2), ("flags", c.c_uint), ("working", c.c_size_t * 2),
                        ("active", c.c_uint), ("affinity", c.c_size_t), ("priority", c.c_uint * 2)]

        class Extended(c.Structure):
            _fields_ = [("basic", Basic), ("io", c.c_uint64 * 6), ("memory", c.c_size_t * 4)]

        return Extended()

    def create_job(self, limits):
        c, k = self.c, self.k
        _limits(limits, POOL_JOB_LIMITS)
        data = self._job_info()
        data.basic.flags, data.basic.active = limits, 1
        job = self._ok(k.CreateJobObjectW(None, None))
        if not k.SetInformationJobObject(c.c_void_p(job), 9, c.byref(data), c.sizeof(data)):
            error = c.WinError(c.get_last_error())
            k.CloseHandle(c.c_void_p(job))
            raise error
        return job

    def create_profile(self, name):
        c, api = self.c, self.env
        sid, text = c.c_void_p(), c.c_wchar_p()
        status = api.CreateAppContainerProfile(name, name, name, None, 0, c.byref(sid))
        created_new = status == 0
        if status & 0xFFFFFFFF == 0x800700B7:
            status = api.DeriveAppContainerSidFromAppContainerName(name, c.byref(sid))
        if status:
            raise c.WinError(status)
        if created_new:
            with self._lock:
                self._created_profiles.add(name)
        try:
            self._ok(self.a.ConvertSidToStringSidW(sid, c.byref(text)))
            return text.value
        finally:
            self.k.LocalFree(text)
            self.a.FreeSid(sid)

    def _descriptor(self, sddl):
        ptr = self.c.c_void_p()
        convert = getattr(self.a, "ConvertStringSecurityDescriptorToSecurityDescriptorW")
        self._ok(convert(sddl, 1, self.c.byref(ptr), None))
        return ptr

    def create_desktop(self, slot):
        """Named CreateWindowStationW requires a Windows service or elevated privileges.

        Never fall back to the interactive WinSta0 station.
        """
        c, u = self.c, self.u
        ws_name = _window_station_name(slot)

        class SECURITY_ATTRIBUTES(c.Structure):
            _fields_ = [("length", c.c_uint), ("sd", c.c_void_p), ("inherit", c.c_int)]

        sd = self._descriptor(f"D:P(A;;GA;;;OW)(A;;GA;;;{slot.appcontainer_sid})")
        attr = SECURITY_ATTRIBUTES(c.sizeof(SECURITY_ATTRIBUTES), sd, False)
        station = desk = None
        try:
            with _NATIVE_LOCK:
                old = self._ok(u.GetProcessWindowStation())
                station = u.CreateWindowStationW(ws_name, CWF_CREATE_ONLY, 0xF037F, c.byref(attr))
                if not station:
                    err = c.get_last_error()
                    cause = c.WinError(err) if hasattr(c, "WinError") else OSError(err, f"winerror={err}")
                    if err == 5:
                        raise LpacRefused(
                            "E_LPAC_PLATFORM",
                            f"CreateWindowStationW({ws_name!r}) denied (winerror=5): dedicated "
                            "non-interactive WindowStation creation requires Windows service/elevated "
                            "privileges; refusing fallback to interactive WinSta0",
                        ) from cause
                    raise LpacRefused("E_LPAC_PLATFORM",
                                      f"CreateWindowStationW({ws_name!r}) failed (winerror={err})") from cause
                self._ok(u.SetProcessWindowStation(c.c_void_p(station)))
                try:
                    desk = self._ok(u.CreateDesktopW("csl-desk", None, None, 0, 0xF01FF, c.byref(attr)))
                finally:
                    self._ok(u.SetProcessWindowStation(c.c_void_p(old)))
            return station, desk
        except BaseException:
            if desk:
                u.CloseDesktop(c.c_void_p(desk))
            if station:
                u.CloseWindowStation(c.c_void_p(station))
            raise
        finally:
            self.k.LocalFree(sd)

    def _attributes(self, attrs, handles, stack):
        c, k, a = self.c, self.k, self.a
        ptr, dword = c.c_void_p, c.c_uint

        class Sid(c.Structure):
            _fields_ = [("sid", ptr), ("flags", dword)]

        class Caps(c.Structure):
            _fields_ = [("app", ptr), ("caps", c.POINTER(Sid)), ("count", dword), ("reserved", dword)]

        def convert(value):
            sid = ptr()
            self._ok(a.ConvertStringSidToSidW(value, c.byref(sid)))
            stack.callback(k.LocalFree, sid)
            return sid

        app, caps = attrs[PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES]
        array = (Sid * len(caps))(*(Sid(convert(s), 4) for s in caps))
        values = {
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: Caps(convert(app), array if caps else None, len(caps), 0),
            PROC_THREAD_ATTRIBUTE_JOB_LIST: (ptr * 2)(*attrs[PROC_THREAD_ATTRIBUTE_JOB_LIST]),
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST: (ptr * 2)(*handles),
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: c.c_uint64(attrs[PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY]),
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY:
                dword(attrs[PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY]),
        }
        size = c.c_size_t()
        k.InitializeProcThreadAttributeList(None, len(values), 0, c.byref(size))
        buf = c.create_string_buffer(size.value)
        self._ok(k.InitializeProcThreadAttributeList(buf, len(values), 0, c.byref(size)))
        stack.callback(k.DeleteProcThreadAttributeList, buf)
        for key, value in values.items():
            self._ok(k.UpdateProcThreadAttribute(buf, 0, key, c.byref(value), c.sizeof(value), None, None))
        return buf, values

    def launch(self, slot, attributes, flags):
        import msvcrt
        import subprocess
        if not self._argv or type(self._argv[0]) is not str or not PureWindowsPath(self._argv[0]).is_absolute():
            raise LpacRefused("E_LPAC_PLATFORM", "absolute worker executable required")
        c, k = self.c, self.k
        ptr, dword = c.c_void_p, c.c_uint

        class Startup(c.Structure):
            _fields_ = [("cb", dword), ("reserved", ptr), ("desktop", c.c_wchar_p), ("title", ptr),
                        ("position", dword * 7), ("flags", dword), ("show", c.c_ushort * 2),
                        ("extra", ptr), ("stdin", ptr), ("stdout", ptr), ("stderr", ptr), ("attrs", ptr)]

        class Process(c.Structure):
            _fields_ = [("process", ptr), ("thread", ptr), ("pid", dword), ("tid", dword)]

        with ExitStack() as parent, _NATIVE_LOCK, ExitStack() as child:
            read, send = os.pipe()
            child.callback(os.close, read)
            parent.callback(os.close, send)
            recv, write = os.pipe()
            child.callback(os.close, write)
            parent.callback(os.close, recv)
            handles = tuple(msvcrt.get_osfhandle(fd) for fd in (read, write))
            for handle in handles:
                os.set_handle_inheritable(handle, True)
            buf, keepalive = self._attributes(attributes, handles, child)
            si, pi = Startup(), Process()
            si.cb, si.flags = c.sizeof(si), 0x100
            si.desktop = f"{_window_station_name(slot)}\\csl-desk"
            si.stdin, si.stdout, si.stderr, si.attrs = *handles, handles[1], c.cast(c.byref(buf), ptr)
            cmd = c.create_unicode_buffer(subprocess.list2cmdline(self._argv))
            env = c.create_unicode_buffer("SystemRoot=" + os.environ["SystemRoot"] + "\0")
            self._ok(k.CreateProcessW(self._argv[0], cmd, None, None, True, flags, env,
                                      os.path.dirname(self._argv[0]), c.byref(si), c.byref(pi)))
            parent.callback(k.CloseHandle, ptr(pi.process))
            parent.callback(k.CloseHandle, ptr(pi.thread))
            parent.callback(k.TerminateProcess, ptr(pi.process), 1)
            times = [c.c_uint64() for _ in range(4)]
            self._ok(k.GetProcessTimes(ptr(pi.process), *(c.byref(t) for t in times)))
            slot.worker_start_time = times[0].value
            slot.worker_handle, slot.worker_pid = pi.process, pi.pid
            with self._lock:
                self._workers[slot.worker_handle] = (pi.thread, send, recv)
            parent.pop_all()

    def _current_user_sid(self) -> str:
        c, a, k = self.c, self.a, self.k
        token, size, text = c.c_void_p(), c.c_uint(), c.c_wchar_p()
        self._ok(a.OpenProcessToken(c.c_void_p(k.GetCurrentProcess()), 0x0008, c.byref(token)))
        try:
            a.GetTokenInformation(token, 1, None, 0, c.byref(size))
            if c.get_last_error() != 122:  # ERROR_INSUFFICIENT_BUFFER
                raise c.WinError(c.get_last_error())
            user = c.create_string_buffer(size.value)
            self._ok(a.GetTokenInformation(token, 1, user, size.value, c.byref(size)))
            # TOKEN_USER starts with the SID pointer in SID_AND_ATTRIBUTES.
            self._ok(a.ConvertSidToStringSidW(c.c_void_p.from_buffer(user), c.byref(text)))
            try:
                return text.value
            finally:
                k.LocalFree(text)
        finally:
            k.CloseHandle(token)

    def access_check(self, slot):
        c, a = self.c, self.a
        primary, imp_token = c.c_void_p(), c.c_void_p()
        SECURITY_IMPERSONATION, TOKEN_IMPERSONATION = 2, 2
        with ExitStack() as stack:
            self._ok(a.OpenProcessToken(c.c_void_p(slot.worker_handle), 0xA, c.byref(primary)))
            stack.callback(self.k.CloseHandle, primary)
            self._ok(a.DuplicateTokenEx(primary, 0x8, None, SECURITY_IMPERSONATION, TOKEN_IMPERSONATION,
                                        c.byref(imp_token)))
            stack.callback(self.k.CloseHandle, imp_token)
            owner_sid = self._current_user_sid()
            sd = self._descriptor(f"O:{owner_sid}G:{owner_sid}D:P(A;;0x3;;;{owner_sid})"
                                  f"(A;;0x1;;;{ALL_APP_PACKAGES_SID})(A;;0x2;;;{ALL_RESTRICTED_APP_PACKAGES_SID})")
            stack.callback(self.k.LocalFree, sd)
            mapping = (c.c_uint * 4)(1, 2, 0, 3)
            priv, size, mask, status = c.create_string_buffer(1024), c.c_uint(1024), c.c_uint(), c.c_int()
            self._ok(a.AccessCheck(sd, imp_token, MAXIMUM_ALLOWED, mapping, priv, c.byref(size),
                                   c.byref(mask), c.byref(status)))
            return bool(status.value), mask.value

    def resume_thread(self, slot):
        with self._lock:
            handle = self._workers[slot.worker_handle][0]
        if self.k.ResumeThread(self.c.c_void_p(handle)) != 1:
            raise LpacRefused("E_LPAC_PLATFORM", "resume failed")

    def dispatch(self, slot, argv):
        import json
        data = json.dumps({"argv": argv}, allow_nan=False).encode() + b"\n"
        with ExitStack() as pipes:
            # Own both descriptors during I/O so a concurrent abort cannot recycle them.
            with self._lock:
                _, send, recv = self._workers[slot.worker_handle]
                output = os.dup(send)
                pipes.callback(os.close, output)
                incoming = os.dup(recv)
                pipes.callback(os.close, incoming)
            stream = pipes.enter_context(os.fdopen(incoming, "rb", closefd=False))
            if len(data) > 65536 or os.write(output, data) != len(data):
                raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
            reply = stream.readline(65537)
        if len(reply) > 65536 or not reply.endswith(b"\n"):
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
        return json.loads(reply)

    def terminate_process(self, slot):
        self._ok(self.k.TerminateProcess(self.c.c_void_p(slot.worker_handle), 1))

    def terminate_job(self, slot):
        ptr = self.c.c_void_p
        with self._lock, ExitStack() as cleanup:
            job, slot.slot_job = slot.slot_job, 0
            worker = self._workers.pop(slot.worker_handle, None)
            if worker:
                thread, send, recv = worker
                cleanup.callback(os.close, recv)
                cleanup.callback(os.close, send)
                cleanup.callback(self.k.CloseHandle, ptr(slot.worker_handle))
                cleanup.callback(self.k.CloseHandle, ptr(thread))
                slot.worker_handle = 0
            if job:
                cleanup.callback(self.k.CloseHandle, ptr(job))
                self._ok(self.k.TerminateJobObject(ptr(job), 1))

    def _delete_profile(self, name: str) -> None:
        hr = self.env.DeleteAppContainerProfile(name)
        if isinstance(hr, int) and ((hr & 0x80000000) == 0 or (hr & 0xFFFFFFFF) == 0x80070002):
            with self._lock:
                self._created_profiles.discard(name)

    def close(self, slots, pool_job):
        def close_handle(close, handle):
            self._ok(close(self.c.c_void_p(handle)))

        # Register in reverse so every job precedes its desktop and station, pool last.
        with ExitStack() as cleanup:
            with self._lock:
                profiles = list(self._created_profiles)
            if profiles and self.env is not None and hasattr(self.env, "DeleteAppContainerProfile"):
                for name in reversed(profiles):
                    cleanup.callback(self._delete_profile, name)
            if pool_job:
                cleanup.callback(close_handle, self.k.CloseHandle, pool_job)
            for slot in reversed(slots):
                if slot.winsta:
                    cleanup.callback(close_handle, self.u.CloseWindowStation, slot.winsta)
                    slot.winsta = 0
                if slot.desktop:
                    cleanup.callback(close_handle, self.u.CloseDesktop, slot.desktop)
                    slot.desktop = 0
                cleanup.callback(self.terminate_job, slot)

    def logon_session_count(self):
        count, sessions = self.c.c_uint(), self.c.c_void_p()
        if self.lsa.LsaEnumerateLogonSessions(self.c.byref(count), self.c.byref(sessions)):
            raise LpacRefused("E_LPAC_PLATFORM", "session count unavailable")
        try:
            return count.value
        finally:
            self.lsa.LsaFreeReturnBuffer(sessions)


class IsolationBackendEval(Protocol):
    def available(self) -> bool: ...


class MxcEvalBackend:
    def available(self) -> bool:
        return os.name == "nt" and "mxc" in get_eval_backends()


def get_eval_backends(env=None) -> dict[str, type[IsolationBackendEval]]:
    return {"mxc": MxcEvalBackend} if (env if env is not None else os.environ).get("RECURSION_LAB_MXC") == "1" else {}
