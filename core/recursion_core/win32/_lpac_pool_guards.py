"""Private Win32 AppContainer backend and validation helpers for ``lpac_pool``."""
from __future__ import annotations

import hashlib
import math
import os
import threading
from contextlib import ExitStack
from pathlib import PureWindowsPath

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


class LpacRefused(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(code, detail)


def _window_station_name(slot) -> str:
    name = slot.winsta_name
    if name is not None:
        if (not isinstance(name, str) or not name.strip() or len(name) > 240
                or any(ch in "\\/" or ord(ch) < 0x20 for ch in name)):
            raise ValueError("invalid window station name")
        return name
    tag = hashlib.sha256(slot.appcontainer_name.encode("utf-8")).hexdigest()[:16]
    return f"csl-ws-{tag}-{slot.slot_id}"


def _limits(flags, required):
    if (flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)
            or flags & required != required):
        raise LpacRefused("E_LPAC_JOB_BREAKAWAY")
    return flags


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"non-finite JSON constant: {token}")


def _finite_float(text: str) -> float:
    val = float(text)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float: {text}")
    return val


class Win32LpacBackendBase:
    """Caller-supplied persistent worker uses one JSON request and response per line."""

    def __init__(self, worker_argv=(), *, native_loader):
        self.c, self.k, self.a, self.u, self.env, self.lsa = native_loader()
        self._argv, self._workers = tuple(worker_argv), {}
        self._created_profiles: set[str] = set()
        self._lock = threading.Lock()
        for fn in (self.k.CreateJobObjectW, self.k.GetCurrentProcess, self.u.GetProcessWindowStation,
                   self.u.CreateWindowStationW, self.u.CreateDesktopW):
            fn.restype = self.c.c_void_p
        self.k.LocalFree.argtypes = [self.c.c_void_p]
        self.a.FreeSid.argtypes = [self.c.c_void_p]
        self._bind_native_signatures()

    def _bind_native_signatures(self) -> None:
        """Bind explicit 64-bit ctypes signatures when backed by real Win32 DLLs."""
        c = self.c
        cdll = getattr(c, "CDLL", None)
        if cdll is None:
            return
        ptr, wstr, uint, slong, sint, size_t = c.c_void_p, c.c_wchar_p, c.c_uint, c.c_long, c.c_int, c.c_size_t
        p_ptr, p_uint, p_sint, p_size_t = c.POINTER(ptr), c.POINTER(uint), c.POINTER(sint), c.POINTER(size_t)
        specs = (
            (self.k, (
                ("CreateJobObjectW", [ptr, wstr], ptr),
                ("GetCurrentProcess", [], ptr),
                ("SetInformationJobObject", [ptr, sint, ptr, uint], sint),
                ("TerminateJobObject", [ptr, uint], sint),
                ("TerminateProcess", [ptr, uint], sint),
                ("CloseHandle", [ptr], sint),
                ("ResumeThread", [ptr], uint),
                ("GetProcessTimes", [ptr, ptr, ptr, ptr, ptr], sint),
                ("InitializeProcThreadAttributeList", [ptr, uint, uint, p_size_t], sint),
                ("UpdateProcThreadAttribute", [ptr, uint, size_t, ptr, size_t, ptr, ptr], sint),
                ("DeleteProcThreadAttributeList", [ptr], None),
                ("CreateProcessW", [wstr, wstr, ptr, ptr, sint, uint, ptr, wstr, ptr, ptr], sint),
            )),
            (self.a, (
                ("OpenProcessToken", [ptr, uint, p_ptr], sint),
                ("GetTokenInformation", [ptr, uint, ptr, uint, p_uint], sint),
                ("DuplicateTokenEx", [ptr, uint, ptr, sint, sint, p_ptr], sint),
                ("AccessCheck", [ptr, ptr, uint, ptr, ptr, p_uint, p_uint, p_sint], sint),
                ("ConvertStringSidToSidW", [wstr, p_ptr], sint),
                ("ConvertSidToStringSidW", [ptr, ptr], sint),
                ("ConvertStringSecurityDescriptorToSecurityDescriptorW", [wstr, uint, p_ptr, ptr], sint),
            )),
            (self.u, (
                ("GetProcessWindowStation", [], ptr),
                ("SetProcessWindowStation", [ptr], sint),
                ("CreateWindowStationW", [wstr, uint, uint, ptr], ptr),
                ("CreateDesktopW", [wstr, wstr, ptr, uint, uint, ptr], ptr),
                ("CloseWindowStation", [ptr], sint),
                ("CloseDesktop", [ptr], sint),
            )),
            (self.env, (
                ("CreateAppContainerProfile", [wstr, wstr, wstr, ptr, uint, p_ptr], slong),
                ("DeriveAppContainerSidFromAppContainerName", [wstr, p_ptr], slong),
                ("DeleteAppContainerProfile", [wstr], slong),
            )),
            (self.lsa, (
                ("LsaEnumerateLogonSessions", [p_uint, p_ptr], slong),
                ("LsaFreeReturnBuffer", [ptr], slong),
            )),
        )
        for dll, entries in specs:
            if not isinstance(dll, cdll):
                continue
            for name, argtypes, restype in entries:
                fn = getattr(dll, name)
                fn.argtypes = argtypes
                fn.restype = restype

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
        if not self._argv or type(self._argv[0]) is not str or not PureWindowsPath(self._argv[0]).is_absolute():
            raise LpacRefused("E_LPAC_PLATFORM", "absolute worker executable required")
        import msvcrt
        import subprocess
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
        if len(data) > 65536:
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
        with ExitStack() as pipes:
            # Own both descriptors during I/O so a concurrent abort cannot recycle them.
            with self._lock:
                _, send, recv = self._workers[slot.worker_handle]
                output = os.dup(send)
                pipes.callback(os.close, output)
                incoming = os.dup(recv)
                pipes.callback(os.close, incoming)
            stream = pipes.enter_context(os.fdopen(incoming, "rb", closefd=False))
            pending = memoryview(data)
            while pending:
                written = os.write(output, pending)
                if written <= 0:
                    raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
                pending = pending[written:]
            reply = stream.readline(65537)
        if len(reply) > 65536 or not reply.endswith(b"\n"):
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
        try:
            parsed = json.loads(
                reply.decode("utf-8"),
                parse_constant=_reject_json_constant,
                parse_float=_finite_float,
            )
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED") from None
        if type(parsed) is not dict:
            raise LpacRefused("E_LPAC_SLOT_QUARANTINED")
        return parsed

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
        # Partial teardown (slots given without pool_job) only deletes those slots' profiles,
        # preserving profiles of still-active deferred slots until they settle or final teardown.
        slot_profiles = {
            name for slot in slots if (name := getattr(slot, "appcontainer_name", None))
        }
        with ExitStack() as cleanup:
            with self._lock:
                if slots and not pool_job:
                    profiles = sorted(name for name in self._created_profiles if name in slot_profiles)
                else:
                    profiles = sorted(self._created_profiles)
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
