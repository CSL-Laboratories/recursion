"""Deadline-bounded subprocess version probes for ``recursion_core.setup.doctor``."""

from __future__ import annotations

import codecs
import contextlib
import dis
import functools
import locale
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import types

_ORIG_SUBPROCESS_RUN, _ORIG_POPEN = subprocess.run, subprocess.Popen
_CREATE_SUSPENDED, _TH32CS_SNAPTHREAD, _THREAD_SUSPEND_RESUME = 0x00000004, 0x00000004, 0x0002
_JOB_KILL_ON_CLOSE, _JOB_EXTENDED_LIMIT_CLASS, _RESUME_ERROR = 0x2000, 9, 0xFFFFFFFF
_DEFAULT_MAX_BYTES, _DEFAULT_REAP_S = 65536, 1.0


def version_encoding() -> str:
    return "utf-8" if sys.flags.utf8_mode else locale.getpreferredencoding(False)


def _delegates_to_orig_run(obj, depth: int = 0, seen: set[tuple[int, int]] | None = None,
                           owner_cls: type | None = None) -> bool:
    if obj is _ORIG_SUBPROCESS_RUN:
        return True
    obj_type = type(obj)
    if depth >= 8 or obj is None or issubclass(obj_type, (type, types.ModuleType, str, bytes, int, float, bool)):
        return False
    seen = set() if seen is None else seen
    key = (id(obj), id(owner_cls))
    if key in seen:
        return False
    seen.add(key)
    nxt = depth + 1
    if obj_type is types.FunctionType:
        refs: list[object] = [obj.__dict__["__wrapped__"]] if "__wrapped__" in obj.__dict__ else []
        if obj.__defaults__:
            refs.extend(obj.__defaults__)
        if obj.__kwdefaults__:
            refs.extend(obj.__kwdefaults__.values())
        for cell in obj.__closure__ or ():
            with contextlib.suppress(ValueError):
                refs.append(cell.cell_contents)
        globs = obj.__globals__
        for instr in dis.get_instructions(obj.__code__):
            name = instr.argval
            if type(name) is not str:
                continue
            if instr.opname in ("LOAD_GLOBAL", "LOAD_NAME"):
                if name in globs:
                    refs.append(globs[name])
            elif owner_cls is not None and instr.opname in ("LOAD_ATTR", "LOAD_METHOD", "LOAD_SUPER_ATTR"):
                attr = getattr(owner_cls, name, None)
                if attr is not None:
                    refs.append(attr)
        return any(_delegates_to_orig_run(v, nxt, seen, owner_cls=owner_cls) for v in refs)
    if obj_type is types.MethodType:
        self_obj = obj.__self__
        meth_cls = self_obj if issubclass(type(self_obj), type) else type(self_obj)
        return (
            _delegates_to_orig_run(obj.__func__, nxt, seen, owner_cls=meth_cls)
            or _delegates_to_orig_run(self_obj, nxt, seen)
        )
    if issubclass(obj_type, functools.partial):
        return any(_delegates_to_orig_run(v, nxt, seen) for v in (obj.func, *obj.args, *obj.keywords.values()))
    if issubclass(obj_type, (tuple, list)):
        return len(obj) <= 32 and any(_delegates_to_orig_run(v, nxt, seen, owner_cls=owner_cls) for v in obj)
    if issubclass(obj_type, dict):
        return len(obj) <= 64 and any(_delegates_to_orig_run(v, nxt, seen, owner_cls=owner_cls) for v in obj.values())
    with contextlib.suppress(AttributeError):
        inst_dict = object.__getattribute__(obj, "__dict__")
        if issubclass(type(inst_dict), dict) and any(_delegates_to_orig_run(v, nxt, seen) for v in inst_dict.values()):
            return True
    cls = obj_type
    for base in cls.__mro__:
        slots = getattr(base, "__slots__", ())
        prefix = base.__name__.lstrip("_")
        for slot in ((slots,) if type(slots) is str else slots):
            if slot == "__dict__":
                continue
            attr_name = f"_{prefix}{slot}" if (prefix and slot.startswith("__") and not slot.endswith("__")) else slot
            with contextlib.suppress(AttributeError):
                if _delegates_to_orig_run(object.__getattribute__(obj, attr_name), nxt, seen):
                    return True
    call_fn = getattr(cls, "__call__", None)
    if type(call_fn) is types.FunctionType or issubclass(type(call_fn), functools.partial):
        if _delegates_to_orig_run(call_fn, nxt, seen, owner_cls=cls):
            return True
    return False


def _use_patched_subprocess_run() -> bool:
    return subprocess.run is not _ORIG_SUBPROCESS_RUN and not _delegates_to_orig_run(subprocess.run)


def _is_real_popen(popen_cls) -> bool:
    return popen_cls is _ORIG_POPEN or (isinstance(popen_cls, type) and issubclass(popen_cls, _ORIG_POPEN))


def _has_real_fds(*streams) -> bool:
    for stream in streams:
        if stream is None:
            continue
        try:
            fd = stream.fileno()
        except (AttributeError, OSError, ValueError):
            return False
        if type(fd) is not int or fd < 0:
            return False
    return True


def _is_pos_int(val) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _is_valid_win_handle(val) -> bool:
    if not _is_pos_int(val):
        return False
    iv = int(val)
    max_ptr = (1 << (sys.maxsize.bit_length() + 1)) - 1
    return iv < max_ptr and iv != 0xFFFFFFFF


def _win_kernel32():
    import ctypes

    if not hasattr(ctypes, "WinDLL"):
        return None, None
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    vp, u32, i32 = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
    for name, argtypes, restype in (
        ("CreateJobObjectW", [vp, ctypes.c_wchar_p], vp), ("SetInformationJobObject", [vp, i32, vp, u32], i32),
        ("AssignProcessToJobObject", [vp, vp], i32), ("TerminateJobObject", [vp, u32], i32),
        ("CreateToolhelp32Snapshot", [u32, u32], vp), ("Thread32First", [vp, vp], i32),
        ("Thread32Next", [vp, vp], i32), ("OpenThread", [u32, i32, u32], vp),
        ("ResumeThread", [vp], u32), ("CancelIoEx", [vp, vp], i32), ("CloseHandle", [vp], i32),
    ):
        fn = getattr(k32, name)
        fn.argtypes, fn.restype = argtypes, restype
    return ctypes, k32


def _cancel_win_io(stream, *, windows_paths: bool) -> bool:
    if not windows_paths or stream is None:
        return False
    try:
        import msvcrt

        ctypes, k32 = _win_kernel32()
        fd = stream.fileno()
        if k32 is None or type(fd) is not int or fd < 0:
            return False
        k32.CancelIoEx(ctypes.c_void_p(msvcrt.get_osfhandle(fd)), None)
        return True
    except (ImportError, OSError, ValueError, AttributeError, TypeError):
        return False


def _assign_win_job(proc, *, windows_paths: bool):
    raw_handle = getattr(proc, "_handle", None)
    if not windows_paths or not _is_valid_win_handle(raw_handle):
        return None
    try:
        ctypes, k32 = _win_kernel32()
        if k32 is None:
            return None
        u32, i64, sz = ctypes.c_uint32, ctypes.c_int64, ctypes.c_size_t

        class _IoCounters(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class _BasicLimitInfo(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", i64), ("PerJobUserTimeLimit", i64), ("LimitFlags", u32),
                ("MinimumWorkingSetSize", sz), ("MaximumWorkingSetSize", sz), ("ActiveProcessLimit", u32),
                ("Affinity", sz), ("PriorityClass", u32), ("SchedulingClass", u32),
            ]

        class _ExtendedLimitInfo(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BasicLimitInfo), ("IoInfo", _IoCounters), ("ProcessMemoryLimit", sz),
                ("JobMemoryLimit", sz), ("PeakProcessMemoryUsed", sz), ("PeakJobMemoryUsed", sz),
            ]

        job = k32.CreateJobObjectW(None, None)
        if not _is_valid_win_handle(job):
            return None
        assigned = False
        try:
            info = _ExtendedLimitInfo()
            info.BasicLimitInformation.LimitFlags = _JOB_KILL_ON_CLOSE
            ok_set = k32.SetInformationJobObject(job, _JOB_EXTENDED_LIMIT_CLASS, ctypes.byref(info), ctypes.sizeof(info))
            if ok_set and k32.AssignProcessToJobObject(job, ctypes.c_void_p(int(raw_handle))):
                assigned = True
                return k32, job
            return None
        finally:
            if not assigned:
                with contextlib.suppress(OSError, ValueError, TypeError):
                    k32.CloseHandle(job)
    except (ImportError, OSError, ValueError, AttributeError, TypeError):
        return None


def _resume_win_process(pid: int, *, k32=None) -> bool:
    if not _is_pos_int(pid):
        return False
    try:
        if k32 is None:
            ctypes, k32 = _win_kernel32()
        else:
            import ctypes
        if k32 is None:
            return False
        u32, i32 = ctypes.c_uint32, ctypes.c_int32

        class _ThreadEntry32(ctypes.Structure):
            _fields_ = [
                ("dwSize", u32), ("cntUsage", u32), ("th32ThreadID", u32), ("th32OwnerProcessID", u32),
                ("tpBasePri", i32), ("tpDeltaPri", i32), ("dwFlags", u32),
            ]

        for attempt in range(3):
            if attempt:
                time.sleep(0.005)
            snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
            if not _is_valid_win_handle(snap):
                continue
            resumed = 0
            try:
                entry = _ThreadEntry32(dwSize=ctypes.sizeof(_ThreadEntry32))
                ok = k32.Thread32First(snap, ctypes.byref(entry))
                while ok:
                    if entry.th32OwnerProcessID == pid:
                        th = k32.OpenThread(_THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID)
                        if _is_valid_win_handle(th):
                            try:
                                if k32.ResumeThread(th) != _RESUME_ERROR:
                                    resumed += 1
                            finally:
                                with contextlib.suppress(OSError, ValueError, TypeError):
                                    k32.CloseHandle(th)
                    ok = k32.Thread32Next(snap, ctypes.byref(entry))
            finally:
                with contextlib.suppress(OSError, ValueError, TypeError):
                    k32.CloseHandle(snap)
            if resumed > 0:
                return True
        return False
    except (ImportError, OSError, ValueError, AttributeError, TypeError):
        return False


def _close_win_job(job_ctx, *, terminate: bool) -> None:
    if job_ctx is None:
        return
    k32, job = job_ctx
    try:
        if terminate:
            with contextlib.suppress(OSError, ValueError, TypeError):
                k32.TerminateJobObject(job, 1)
    finally:
        with contextlib.suppress(OSError, ValueError, TypeError):
            k32.CloseHandle(job)


def _kill_win_tree_fallback(pid: int) -> None:
    taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
    if not os.path.isfile(taskkill):
        taskkill = shutil.which("taskkill") or ""
    if not taskkill:
        return
    with contextlib.suppress(OSError):
        tk = subprocess.Popen(
            [taskkill, "/PID", str(pid), "/T", "/F"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            tk.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                tk.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                tk.wait(timeout=0.5)


def _verified_posix_pgid(proc, *, direct_session: bool = False) -> int | None:
    if not issubclass(type(proc), _ORIG_POPEN) or not getattr(proc, "_child_created", False):
        return None
    pid = getattr(proc, "pid", None)
    if not _is_pos_int(pid) or pid == os.getpid():
        return None
    getpgrp = getattr(os, "getpgrp", None)
    if getpgrp is not None:
        try:
            if pid == getpgrp():
                return None
        except OSError:
            return None
    getpgid = getattr(os, "getpgid", None)
    if getpgid is None:
        return int(pid) if direct_session else None
    try:
        if getpgid(pid) != pid:
            return None
    except OSError:
        return None
    return int(pid)


def _kill_posix_group(verified_pgid: int | None) -> None:
    if not _is_pos_int(verified_pgid):
        return
    sig, killpg = getattr(signal, "SIGKILL", signal.SIGTERM), getattr(os, "killpg", None)
    with contextlib.suppress(OSError):
        killpg(verified_pgid, sig) if killpg is not None else os.kill(-verified_pgid, sig)


def rmtree_scratch(path: str) -> None:
    deadline = time.monotonic() + 1.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            if time.monotonic() >= deadline:
                shutil.rmtree(path, ignore_errors=True)
                return
            time.sleep(0.02)


def append_bounded(buf: bytearray, chunk: bytes | str, trunc: list[bool], idx: int,
                   max_bytes: int = _DEFAULT_MAX_BYTES) -> None:
    if isinstance(chunk, str):
        chunk = chunk.encode(version_encoding())
    left = max_bytes - len(buf)
    if left > 0:
        buf.extend(chunk[:left])
    if len(chunk) > left:
        trunc[idx] = True


def _drain_stream(stream, buf: bytearray, stop: threading.Event, trunc: list[bool],
                  read_errs: list[BaseException | None], idx: int, max_bytes: int) -> None:
    try:
        while not stop.is_set() and (chunk := stream.read(8192)):
            append_bounded(buf, chunk, trunc, idx, max_bytes)
    except (OSError, ValueError) as exc:
        if not stop.is_set():
            read_errs[idx] = exc
    except Exception as exc:
        read_errs[idx] = exc


def _drain_posix_pipes(proc, deadline: float, out_buf: bytearray, err_buf: bytearray,
                       trunc: list[bool], max_bytes: int) -> bool:
    import selectors

    with selectors.DefaultSelector() as sel:
        for idx, (stream, buf) in enumerate(((proc.stdout, out_buf), (proc.stderr, err_buf))):
            if stream is not None:
                with contextlib.suppress(AttributeError, OSError, ValueError):
                    os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_READ, (idx, buf))
        while sel.get_map():
            if (rem := deadline - time.monotonic()) <= 0.0:
                return False
            if not (events := sel.select(timeout=rem)):
                if time.monotonic() >= deadline:
                    return False
                continue
            for key, _mask in events:
                idx, buf = key.data
                try:
                    chunk = os.read(key.fd, 8192)
                except (BlockingIOError, InterruptedError):
                    continue
                sel.unregister(key.fileobj) if not chunk else append_bounded(buf, chunk, trunc, idx, max_bytes)
    return True


def decode_version_output(raw: bytes, truncated: bool) -> str:
    enc = version_encoding()
    if truncated:
        decoded = codecs.getincrementaldecoder(enc)("strict").decode(raw, final=False)
    else:
        decoded = raw.decode(enc)
    return decoded.replace("\r\n", "\n").replace("\r", "\n")


def _close_stream(stream, threads, *, windows_paths: bool) -> None:
    if stream is not None and not (
        windows_paths and _has_real_fds(stream) and any(t.is_alive() for t, s in threads if s is stream)
    ):
        with contextlib.suppress(OSError, ValueError):
            stream.close()


def _cleanup_probe(proc, job_ctx, threads, *, windows_paths: bool, verified_pgid: int | None,
                   completed: bool, resumed: bool, suspended_assigned: bool, reap_timeout: float,
                   preserve_base_exc: bool = False) -> None:
    pending_base: BaseException | None = None
    pending_exc: Exception | None = None

    def _run_step(fn, *, ignore: tuple[type[BaseException], ...] = ()) -> tuple[bool, object]:
        nonlocal pending_base, pending_exc
        try:
            return True, fn()
        except ignore:
            return False, None
        except Exception as exc:
            if pending_exc is None:
                pending_exc = exc
            return False, None
        except BaseException as exc:
            if pending_base is None:
                pending_base = exc
            return False, None

    already_reaped = getattr(proc, "returncode", None) is not None
    if already_reaped:
        verified_pgid = None
    pid = getattr(proc, "pid", None)
    has_win = windows_paths and _is_valid_win_handle(getattr(proc, "_handle", None)) and _is_pos_int(pid)

    def _any_reader_alive() -> bool:
        alive = False
        for t, _s in threads:
            ok_a, res_a = _run_step(t.is_alive)
            if not ok_a or res_a:
                alive = True
        return alive

    def _terminate_tree() -> None:
        nonlocal job_ctx, verified_pgid
        if has_win and resumed and not suspended_assigned and (not already_reaped or _any_reader_alive()):
            _run_step(lambda: _kill_win_tree_fallback(pid))
        if job_ctx is not None:
            ctx, job_ctx = job_ctx, None
            _run_step(lambda: _close_win_job(ctx, terminate=True))
        if verified_pgid is not None:
            pgid, verified_pgid = verified_pgid, None
            _run_step(lambda: _kill_posix_group(pgid))

    if not completed:
        _terminate_tree()
    ok_poll, poll_res = _run_step(proc.poll, ignore=(OSError,))
    running = True if not ok_poll else (poll_res is None)
    if completed and running:
        _terminate_tree()
    if running:
        _run_step(proc.kill, ignore=(OSError,))
        _run_step(lambda: proc.wait(timeout=reap_timeout), ignore=(OSError, subprocess.TimeoutExpired))
    if job_ctx is not None:
        ctx, job_ctx = job_ctx, None
        _run_step(lambda: _close_win_job(ctx, terminate=not completed))
    for t, stream in threads:
        def _cancel_and_join(th=t, st=stream) -> None:
            if th.is_alive() and _cancel_win_io(st, windows_paths=windows_paths):
                cancel_until = time.monotonic() + 0.25
                while th.is_alive() and time.monotonic() < cancel_until:
                    th.join(timeout=0.01)
                    if th.is_alive():
                        _cancel_win_io(st, windows_paths=windows_paths)
        _run_step(_cancel_and_join)
    _run_step(lambda: _close_stream(proc.stdout, threads, windows_paths=windows_paths))
    _run_step(lambda: _close_stream(proc.stderr, threads, windows_paths=windows_paths))
    for t, _stream in threads:
        _run_step(lambda th=t: th.join(timeout=0.05) if th.is_alive() else None)
    if not preserve_base_exc:
        if pending_base is not None:
            raise pending_base
        if pending_exc is not None:
            raise pending_exc


def run_version_bounded(
    cmd: list[str], *, cwd: str, env: dict[str, str], timeout: float,
    reap_timeout: float = _DEFAULT_REAP_S, max_bytes: int = _DEFAULT_MAX_BYTES,
    windows_paths: bool | None = None,
) -> tuple[int, str, str]:
    deadline = time.monotonic() + timeout
    windows_paths = (os.name == "nt" and os.sep == "\\") if windows_paths is None else windows_paths
    is_real_win = windows_paths and bool(getattr(subprocess, "_mswindows", False))
    is_real_posix = not windows_paths and not getattr(subprocess, "_mswindows", False)
    popen_kwargs: dict[str, object] = {
        "stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
        "cwd": cwd, "env": env, "bufsize": 0,
    }
    real_popen = _is_real_popen(subprocess.Popen)
    launched_suspended = is_real_win and real_popen
    if launched_suspended:
        popen_kwargs["creationflags"] = _CREATE_SUSPENDED
    elif is_real_posix:
        popen_kwargs["start_new_session"] = True
    proc, job_ctx, verified_pgid = None, None, None
    suspended_assigned, resumed, completed = False, not launched_suspended, False
    out_buf, err_buf, trunc = bytearray(), bytearray(), [False, False]
    read_errs: list[BaseException | None] = [None, None]
    stop, threads, active_exc = threading.Event(), [], None
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        if is_real_posix:
            verified_pgid = _verified_posix_pgid(proc, direct_session=real_popen)
        job_ctx = _assign_win_job(proc, windows_paths=windows_paths)
        if launched_suspended:
            if job_ctx is None:
                raise OSError("failed to assign suspended version probe to Windows job object")
            suspended_assigned = True
            if not _resume_win_process(getattr(proc, "pid", 0), k32=job_ctx[0]):
                raise OSError("failed to resume suspended version probe")
            resumed = True
        if not windows_paths and _has_real_fds(proc.stdout, proc.stderr):
            if not _drain_posix_pipes(proc, deadline, out_buf, err_buf, trunc, max_bytes):
                raise subprocess.TimeoutExpired(cmd, timeout)
            rc = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            verified_pgid = None
        else:
            for idx, (stream, buf) in enumerate(((proc.stdout, out_buf), (proc.stderr, err_buf))):
                if stream is not None:
                    t = threading.Thread(
                        target=_drain_stream, args=(stream, buf, stop, trunc, read_errs, idx, max_bytes), daemon=True,
                    )
                    t.start()
                    threads.append((t, stream))
            rc = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            verified_pgid = None
            for t, _stream in threads:
                t.join(timeout=max(0.0, deadline - time.monotonic()))
                if t.is_alive():
                    raise subprocess.TimeoutExpired(cmd, timeout)
            for err in read_errs:
                if err is not None:
                    raise err if isinstance(err, (OSError, RuntimeError)) else OSError(f"version probe pipe read failed: {err}")
        out_text = decode_version_output(bytes(out_buf), trunc[0])
        err_text = decode_version_output(bytes(err_buf), trunc[1])
        completed = True
        return rc, out_text, err_text
    except BaseException as exc:
        active_exc = exc
        raise
    finally:
        stop.set()
        if proc is not None:
            preserve_base = active_exc is not None and not isinstance(active_exc, Exception)
            try:
                _cleanup_probe(
                    proc, job_ctx, threads, windows_paths=windows_paths, verified_pgid=verified_pgid,
                    completed=completed, resumed=resumed, suspended_assigned=suspended_assigned,
                    reap_timeout=reap_timeout, preserve_base_exc=preserve_base,
                )
            except Exception:
                if not preserve_base:
                    raise


def exec_version(
    cmd: list[str], *, cwd: str, env: dict[str, str], timeout: float,
    reap_timeout: float = _DEFAULT_REAP_S, max_bytes: int = _DEFAULT_MAX_BYTES,
    windows_paths: bool | None = None, runner=None,
) -> tuple[int, str, str]:
    if runner is not None:
        return runner(cmd, cwd=cwd, env=env, timeout=timeout)
    if _use_patched_subprocess_run():
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, cwd=cwd, env=env, check=False)
        return done.returncode, done.stdout, done.stderr
    return run_version_bounded(cmd, cwd=cwd, env=env, timeout=timeout, reap_timeout=reap_timeout, max_bytes=max_bytes, windows_paths=windows_paths)
