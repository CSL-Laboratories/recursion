"""Isolated, single-threaded POSIX exec helper. Runnable with Python -I -S."""
from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import json
import os
import struct
import sys
import threading
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from dataclasses import asdict, dataclass, replace

try:
    import fcntl
except ImportError:
    fcntl = None

SPEC_MAX_BYTES = 262144
FORBIDDEN_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "PYTHONSTARTUP", "PYTHONPATH", "PYTHONINSPECT",
})
_FORBIDDEN_ENV_PREFIXES = (
    "LD_", "DYLD_", "PYTHON", "BASH_FUNC_", "PERL", "RUBY", "GIT_CONFIG_",
    "LUA_INIT", "LUA_PATH", "LUA_CPATH", "DOTNET_", "CORECLR_", "COR_",
)
_SAFE_PYTHON_ENV_KEYS = frozenset({
    "PYTHONSAFEPATH", "PYTHONNOUSERSITE", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHON_GIL", "PYTHONUNBUFFERED",
})
_EXTRA_FORBIDDEN_ENV_KEYS = frozenset({
    "GCONV_PATH", "GLIBC_TUNABLES", "BASH_ENV", "ENV", "IFS", "SHELLOPTS", "BASHOPTS", "PS4",
    "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB",
    "NODE_OPTIONS", "NODE_PATH", "JDK_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "IBM_JAVA_OPTIONS",
    "PHPRC", "PHP_INI_SCAN_DIR", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "LESSOPEN", "LESSCLOSE",
})
FORCED_ENV = {"PYTHON_DISABLE_REMOTE_DEBUG": "1"}
DENIED_SECCOMP_SYSCALLS = ("ptrace", "process_vm_readv", "process_vm_writev", "pidfd_getfd")
DENIED_SECCOMP_NUMBERS = {"x86_64": (101, 310, 311, 438), "aarch64": (117, 270, 271, 438)}
AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7
AUDIT_ARCH_BY_MACHINE = {"x86_64": AUDIT_ARCH_X86_64, "aarch64": AUDIT_ARCH_AARCH64}
X32_SYSCALL_BIT = 0x40000000
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO_EPERM = 0x00050001
SECCOMP_RET_ALLOW = 0x7FFF0000
_SPAWN_LOCK = threading.Lock()
PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS = 4, 38
SYS_close_range, CLOSE_RANGE_CLOEXEC = 436, 4
SECCOMP_SET_MODE_FILTER = 1


class PreExecError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(code, detail)


@dataclass(frozen=True)
class TrampolineSpec:
    target: str
    argv: tuple[str, ...]
    env: dict[str, str]
    keep_fds: tuple[int, ...] = (0, 1, 2)
    seccomp_bpf_b64: str | None = None
    seccomp_bpf_sha256: str | None = None


def assert_single_threaded(*, task_dir="/proc/self/task"):
    try:
        single = threading.active_count() == 1
        if sys.platform.startswith("linux"):
            single = single and len(os.listdir(task_dir)) == 1
    except OSError:
        single = False
    if not single:
        raise PreExecError("E_PREEXEC_THREADED")


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def _string(value):
    return type(value) is str and "\0" not in value


def _decode(data):
    raw = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
    spec = TrampolineSpec(**raw)
    if not (_string(spec.target) and os.path.isabs(spec.target)
            and type(spec.argv) is list and spec.argv and all(map(_string, spec.argv))
            and isinstance(spec.env, dict)
            and all(k and "=" not in k and _string(k) and _string(v) for k, v in spec.env.items())
            and type(spec.keep_fds) in (tuple, list)
            and all(type(fd) is int and 0 <= fd < 2**31 for fd in spec.keep_fds)
            and ((spec.seccomp_bpf_b64 is None and spec.seccomp_bpf_sha256 is None)
                 or (_string(spec.seccomp_bpf_b64) and _string(spec.seccomp_bpf_sha256)))):
        raise ValueError("invalid fields")
    return replace(spec, argv=tuple(spec.argv), keep_fds=tuple(spec.keep_fds))


def read_spec_from_fd(fd: int = 3, *, max_bytes: int = SPEC_MAX_BYTES) -> TrampolineSpec:
    data = bytearray()
    limit = min(max_bytes, SPEC_MAX_BYTES)
    try:
        while len(data) <= limit:
            block = os.read(fd, min(65536, limit + 1 - len(data)))
            if not block:
                return _decode(data)
            data.extend(block)
    except (OSError, TypeError, ValueError, RecursionError, OverflowError):
        pass
    raise PreExecError("E_PREEXEC_SPEC_INVALID")


def _is_forbidden_env_key(key: str) -> bool:
    upper = key.upper()
    if upper in FORCED_ENV or upper in _SAFE_PYTHON_ENV_KEYS:
        return False
    return (upper in FORBIDDEN_ENV_KEYS or upper in _EXTRA_FORBIDDEN_ENV_KEYS
            or upper.startswith(_FORBIDDEN_ENV_PREFIXES))


def scrub_env(raw_env: Mapping[str, str], *, inject_forbidden_check=None) -> dict[str, str]:
    if not isinstance(raw_env, Mapping) or (
            inject_forbidden_check is not None and not isinstance(inject_forbidden_check, Mapping)):
        raise PreExecError("E_PREEXEC_ENV_TAINT")
    env = {}
    for k, v in raw_env.items():
        if not _string(k):
            raise PreExecError("E_PREEXEC_ENV_TAINT")
        if not _is_forbidden_env_key(k) and k.upper() not in FORCED_ENV:
            env[k] = v
    env.update(FORCED_ENV)
    if inject_forbidden_check is not None:
        for k, v in inject_forbidden_check.items():
            if not _string(k):
                raise PreExecError("E_PREEXEC_ENV_TAINT")
            env[k] = v
    if (env.get("PYTHON_DISABLE_REMOTE_DEBUG") != "1"
            or any(not k or "=" in k or not _string(v)
                   or _is_forbidden_env_key(k) or (k.upper() in FORCED_ENV and k not in FORCED_ENV)
                   for k, v in env.items())):
        raise PreExecError("E_PREEXEC_ENV_TAINT")
    return env


def _syscall(number, *args):
    import ctypes
    if not sys.platform.startswith("linux"):
        raise PreExecError("E_PREEXEC_PLATFORM")
    call = ctypes.CDLL(None, use_errno=True).syscall
    call.restype = ctypes.c_long
    result = call(number, *args)
    if result == -1:
        raise OSError(ctypes.get_errno(), "syscall")
    return result


def apply_linux_prctl(*, prctl_fn=None):
    if prctl_fn is None:
        if not sys.platform.startswith("linux"):
            raise PreExecError("E_PREEXEC_PLATFORM")
        import ctypes
        prctl_fn = ctypes.CDLL(None, use_errno=True).prctl
    try:
        for op, value in ((PR_SET_DUMPABLE, 0), (PR_SET_NO_NEW_PRIVS, 1)):
            if prctl_fn(op, value, 0, 0, 0) not in (None, 0):
                raise OSError
    except OSError as exc:
        raise PreExecError("E_PREEXEC_SECCOMP", "prctl") from exc


def pack_whitelisted_fds(keep_fds: Sequence[int], *, dup2_fn=os.dup2, close_fn=os.close):
    """After packing, return the highest kept index and old-to-new mapping."""
    sources = tuple(dict.fromkeys(keep_fds))
    mapping = {fd: i for i, fd in enumerate(sources)}
    start = max(max(sources, default=-1), len(keep_fds)) + 1
    temps = []
    try:
        try:
            for i, fd in enumerate(sources):
                dup2_fn(fd, start + i)
                temps.append(start + i)
            for i, fd in enumerate(temps):
                dup2_fn(fd, i)
        finally:
            for fd in temps:
                close_fn(fd)
    except (OSError, OverflowError, ValueError) as exc:
        raise PreExecError("E_PREEXEC_FD_SCRUB") from exc
    return len(sources) - 1, mapping


def _fd_scan(min_fd, platform_name, fd_dir, max_fd_fn):
    if platform_name.startswith("linux"):
        return sorted(int(s) for s in os.listdir(fd_dir) if s.isdecimal() and int(s) >= min_fd)
    if platform_name == "darwin":
        if max_fd_fn is None:
            if sys.platform != "darwin":
                raise PreExecError("E_PREEXEC_PLATFORM")
            import ctypes
            max_fd_fn = ctypes.CDLL(None).getdtablesize
        limit = max_fd_fn()
        if limit <= 0:
            raise OSError
        return range(min_fd, limit)
    raise PreExecError("E_PREEXEC_PLATFORM")


def _scan_flags(min_fd, platform_name, fd_dir, fcntl_fn, max_fd_fn, *, check):
    changed = []
    if fcntl_fn is None:
        if fcntl is None:
            raise PreExecError("E_PREEXEC_PLATFORM")
        fcntl_fn = fcntl.fcntl
    try:
        for fd in _fd_scan(min_fd, platform_name or sys.platform, fd_dir, max_fd_fn):
            try:
                flags = fcntl_fn(fd, getattr(fcntl, "F_GETFD", 1))
                bit = getattr(fcntl, "FD_CLOEXEC", 1)
                if not flags & bit:
                    if check:
                        raise PreExecError("E_PREEXEC_FD_LEAK")
                    fcntl_fn(fd, getattr(fcntl, "F_SETFD", 2), flags | bit)
                    changed.append(fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
    except OSError as exc:
        raise PreExecError("E_PREEXEC_FD_SCRUB") from exc
    return changed


def verify_fds_cloexec(min_fd, *, platform_name=None, fd_dir="/proc/self/fd",
                       fcntl_fn=None, max_fd_fn=None):
    _scan_flags(min_fd, platform_name, fd_dir, fcntl_fn, max_fd_fn, check=True)


def scrub_fds_cloexec(min_fd: int, *, platform_name=None, syscall_fn=None,
                      fd_dir="/proc/self/fd", fcntl_fn=None, max_fd_fn=None) -> list[int]:
    platform_name = platform_name or sys.platform
    if platform_name.startswith("linux"):
        try:
            if syscall_fn is None and (not hasattr(os, "uname") or os.uname().machine not in ("x86_64", "aarch64")):
                raise OSError(errno.ENOSYS, "unknown ABI")
            if (syscall_fn or _syscall)(SYS_close_range, min_fd, 0xFFFFFFFF, CLOSE_RANGE_CLOEXEC) not in (0, None):
                raise OSError
            return []
        except OSError as exc:
            if exc.errno not in (errno.ENOSYS, errno.EINVAL):
                raise PreExecError("E_PREEXEC_FD_SCRUB") from exc
    return _scan_flags(min_fd, platform_name, fd_dir, fcntl_fn, max_fd_fn, check=False)


def _require_64bit_userspace():
    if struct.calcsize("P") != 8:
        raise PreExecError("E_PREEXEC_SECCOMP", "64-bit userspace required")


def build_default_seccomp_bpf(machine: str | None = None) -> bytes:
    if machine is None:
        _require_64bit_userspace()
        machine = os.uname().machine if hasattr(os, "uname") else None
    if machine not in AUDIT_ARCH_BY_MACHINE:
        raise PreExecError("E_PREEXEC_SECCOMP", "unsupported architecture")
    denied = DENIED_SECCOMP_NUMBERS[machine]
    instructions = [
        (0x20, 0, 0, 4),  # seccomp_data.arch
        (0x15, 1, 0, AUDIT_ARCH_BY_MACHINE[machine]),
        (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
        (0x20, 0, 0, 0),  # seccomp_data.nr
    ]
    if machine == "x86_64":
        # x32 shares the audit architecture but uses a different syscall table.
        instructions.append((0x35, len(denied) + 2, 0, X32_SYSCALL_BIT))
    instructions += [
        *((0x15, len(denied) - i, 0, nr) for i, nr in enumerate(denied)),
        (0x06, 0, 0, SECCOMP_RET_ALLOW),
        (0x06, 0, 0, SECCOMP_RET_ERRNO_EPERM),
    ]
    if machine == "x86_64":
        instructions.append((0x06, 0, 0, SECCOMP_RET_KILL_PROCESS))
    return b"".join(struct.pack("=HBBI", *insn) for insn in instructions)


def _install(data):
    _require_64bit_userspace()
    import ctypes
    if not sys.platform.startswith("linux"):
        raise PreExecError("E_PREEXEC_PLATFORM")
    if not hasattr(os, "uname"):
        raise PreExecError("E_PREEXEC_PLATFORM")
    number = {"x86_64": 317, "aarch64": 277}.get(os.uname().machine)
    if not number or not data or len(data) % 8 or len(data) > 4096 * 8:
        raise PreExecError("E_PREEXEC_SECCOMP")

    class Program(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("filters", ctypes.c_void_p)]

    filters = ctypes.create_string_buffer(data)
    program = Program(len(data) // 8, ctypes.addressof(filters))
    return _syscall(number, SECCOMP_SET_MODE_FILTER, 0, ctypes.byref(program))


def verify_and_install_seccomp(bpf_bytes: bytes, expected_sha256: str, *, seccomp_fn=None):
    if not (isinstance(expected_sha256, str) and expected_sha256.isascii() and
            hmac.compare_digest(hashlib.sha256(bpf_bytes).hexdigest(), expected_sha256)):
        raise PreExecError("E_PREEXEC_BPF_DIGEST")
    _install_filter(bpf_bytes, seccomp_fn)


def _install_filter(bpf_bytes, seccomp_fn):
    try:
        result = (seccomp_fn or _install)(bpf_bytes)
        if result is False or result not in (0, None, True):
            raise OSError
    except OSError as exc:
        raise PreExecError("E_PREEXEC_SECCOMP") from exc


def spawn_via_trampoline(spec: TrampolineSpec, *, extra_env=None, expected_bpf_sha256: str | None = None) -> int:
    if os.name != "posix" or not hasattr(os, "posix_spawn") or sys.platform not in ("linux", "darwin"):
        raise PreExecError("E_PREEXEC_PLATFORM")
    import tempfile
    clean_env = scrub_env(extra_env or {})
    try:
        # Validate before opening a spec file that might occupy a missing source fd.
        raw = json.dumps(asdict(spec), allow_nan=False).encode()
        if len(raw) > SPEC_MAX_BYTES:
            raise PreExecError("E_PREEXEC_SPEC_INVALID")
        spec = _decode(raw)
        for fd in spec.keep_fds:
            os.fstat(fd)
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise PreExecError("E_PREEXEC_SPEC_INVALID") from exc
    except OSError as exc:
        raise PreExecError("E_PREEXEC_FD_SCRUB") from exc
    # A seekable unlinked file cannot deadlock on a full pipe before spawn.
    with tempfile.TemporaryFile() as stream:
        spec_fd = stream.fileno()
        actions = []
        sources = dict.fromkeys((*spec.keep_fds, spec_fd))
        if 3 in spec.keep_fds:
            dest = max(sources) + 1
            actions.append((os.POSIX_SPAWN_DUP2, 3, dest))
            spec = replace(spec, keep_fds=tuple(dest if n == 3 else n for n in spec.keep_fds))
        data = json.dumps(asdict(spec), allow_nan=False).encode()
        if len(data) > SPEC_MAX_BYTES:
            raise PreExecError("E_PREEXEC_SPEC_INVALID")
        stream.write(data)
        stream.seek(0)
        if spec_fd != 3:
            actions.append((os.POSIX_SPAWN_DUP2, spec_fd, 3))
        args = [sys.executable, "-I", "-S", "-B", os.path.abspath(__file__), "--trampoline"]
        if expected_bpf_sha256 is not None:
            args.append(expected_bpf_sha256)
        # Serialize changes to shared sources. Restore even on partial setup or spawn failure.
        with _SPAWN_LOCK, ExitStack() as restore:
            for fd in sources:
                if not os.get_inheritable(fd):
                    os.set_inheritable(fd, True)
                    restore.callback(os.set_inheritable, fd, False)
            return os.posix_spawn(sys.executable, args, clean_env, file_actions=actions)


def run_trampoline(spec_fd: int = 3, *, execve_fn=os.execve, prctl_fn=None,
                   pack_fn=pack_whitelisted_fds, scrub_fn=scrub_fds_cloexec,
                   check_fn=verify_fds_cloexec, seccomp_fn=None, inject_forbidden_check=None,
                   expected_bpf_sha256: str | None = None):
    assert_single_threaded()
    try:
        spec = read_spec_from_fd(spec_fd)
    finally:
        os.close(spec_fd)
    env = scrub_env(spec.env, inject_forbidden_check=inject_forbidden_check)
    if sys.platform.startswith("linux"):
        apply_linux_prctl(prctl_fn=prctl_fn)
    elif sys.platform != "darwin":
        raise PreExecError("E_PREEXEC_PLATFORM")
    high, _ = pack_fn(spec.keep_fds)
    scrub_fn(high + 1)
    check_fn(high + 1)
    if sys.platform.startswith("linux"):
        _install_filter(build_default_seccomp_bpf(), seccomp_fn)
    if spec.seccomp_bpf_b64 is not None:
        if expected_bpf_sha256 is None or spec.seccomp_bpf_sha256 != expected_bpf_sha256:
            raise PreExecError("E_PREEXEC_BPF_DIGEST")
        try:
            data = base64.b64decode(spec.seccomp_bpf_b64, validate=True)
        except ValueError as exc:
            raise PreExecError("E_PREEXEC_SPEC_INVALID") from exc
        verify_and_install_seccomp(data, expected_bpf_sha256, seccomp_fn=seccomp_fn)
    elif expected_bpf_sha256 is not None:
        raise PreExecError("E_PREEXEC_BPF_DIGEST")
    return execve_fn(spec.target, spec.argv, env)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or sys.argv[1] != "--trampoline":
        sys.exit(2)
    try:
        run_trampoline(expected_bpf_sha256=sys.argv[2] if len(sys.argv) == 3 else None)
    except PreExecError as error:
        sys.exit(error.code)
