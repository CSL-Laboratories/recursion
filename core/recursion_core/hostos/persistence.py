"""Cross-OS service plans, owner-only state directories and single-instance locks.

Importing this module starts no process, imports no ``subprocess``, and loads no Windows DLL.
"""

from __future__ import annotations

import contextlib
import errno
import ntpath
import os
import stat
import sys
import threading
import weakref
from collections.abc import Callable
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
else:
    Any = getattr(sys.modules.get("typing"), "Any", 'sys.modules["typing"].Any')

WIN32_LOCK_NAME = "recursion-daemon.lock"
WIN32_STATE_NAME = "Recursion"
_module = _win32 = sys.modules[__name__]  # Access through the module so lazy exports remain replaceable.

__all__ = [
    "DEFAULT_POSIX_EXEC", "POSIX_LOCK_NAME", "WIN32_LOCK_NAME", "WIN32_STATE_NAME",
    "DarwinPersistence", "HostPersistence", "InstanceLock", "LinuxPersistence",
    "PersistenceRefused", "ServicePlan", "StateRootCheck", "Win32Persistence",
    "canonical_lock_key", "describe_host", "is_native_win32", "normalize_platform",
    "persistence_for", "process_held_lock",
]

POSIX_LOCK_NAME = "recursion-daemon.lock"
# Literals keep boot lazy: byte-identical to daemon_unit.DAEMON_MODULE and daemon_launchd.LABEL (GV-20 tests).
DEFAULT_POSIX_EXEC: tuple[str, ...] = ("/usr/bin/python3", "-I", "-X", "gil=0", "-m", "recursion_core.daemon")
_DEFAULT_DARWIN_LABEL = "recursiond"
_VALID_ACTIONS = frozenset({"install", "upgrade", "uninstall"})
_WIN32_UNAVAILABLE = frozenset({"platform_unsupported", "localappdata_missing"})
_WIN32_INVALID = frozenset({"path_refused", "sid_refused"})

class PersistenceRefused(RuntimeError):
    """Typed fail-closed refusal raised by cross-OS host persistence checks."""

    def __init__(self, code: str, reason: str, detail: str = "") -> None:
        self.code, self.reason, self.detail = code, reason, (detail or reason)
        super().__init__(f"{code} ({reason}): {self.detail}")

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "reason": self.reason, "detail": self.detail}

class _FrozenRecord:
    __slots__ = ()

    def _values(self): return tuple(getattr(self, k) for k in self.__slots__)
    def __setattr__(self, name, value): raise AttributeError(f"cannot assign to field {name!r}")
    def __delattr__(self, name): raise AttributeError(f"cannot delete field {name!r}")
    def __reduce__(self): return type(self), self._values()
    def __hash__(self): return hash(self._values())
    def __eq__(self, other):
        return self._values() == other._values() if type(self) is type(other) else NotImplemented
    def __repr__(self):
        fields = ", ".join(f"{k}={getattr(self, k)!r}" for k in self.__slots__)
        return f"{type(self).__qualname__}({fields})"
    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}

class ServicePlan(_FrozenRecord):
    """Non-executing cross-OS service persistence plan."""

    def __init__(
        self, platform: str, supervisor: str, action: str, unit_name: str, commands: tuple[tuple[str, ...], ...],
        artifact_kind: str, artifact_text: str, state_dir: str, lock_path: str, cli_gate_status: str,
    ) -> None:
        values = locals()
        for name in self.__slots__:
            object.__setattr__(self, name, values[name])

    __annotations__ = __init__.__annotations__.copy()
    del __annotations__["return"]
    __slots__ = __match_args__ = tuple(__annotations__)

    def to_dict(self) -> dict[str, Any]:
        out = super().to_dict()
        out["commands"] = [list(cmd) for cmd in self.commands]
        return out

class StateRootCheck(_FrozenRecord):
    """Result of verifying a platform-native owner-only state directory."""

    def __init__(self, platform: str, path: str, acl_backend: str, verified: bool, repaired: bool, owner: str) -> None:
        values = locals()
        for name in self.__slots__:
            object.__setattr__(self, name, values[name])

    __annotations__ = __init__.__annotations__.copy()
    del __annotations__["return"]
    __slots__ = __match_args__ = tuple(__annotations__)


_PROCESS_LOCKS_LOCK = threading.Lock()
_PROCESS_HELD_LOCKS: dict[str, weakref.WeakSet[InstanceLock]] = {}


def is_native_win32() -> bool:
    """True only on real native Windows CPython (never simulated-Windows on POSIX)."""
    return (sys.platform == "win32" and os.name == "nt"
            and os.path.__name__ == "ntpath" and hasattr(sys, "getwindowsversion"))


def canonical_lock_key(path: str) -> str:
    """Normalize a lock path into a stable process-wide key across POSIX, Win32, and UNC forms."""
    if not path or not (raw := str(path).strip()):
        return ""
    if raw[0] == "/":
        return os.path.normpath(raw)
    if raw.startswith("\\\\?\\"):
        raw = "\\\\" + raw[8:] if raw[:8].upper() == "\\\\?\\UNC\\" else raw[4:]
    unc = raw.startswith("\\\\")
    if unc or (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha()):
        cleaned = raw.replace("/", "\\")
        offset = 2 if unc else 0
        if cleaned.find("\\\\", offset) >= 0:
            tail = cleaned[offset:].replace("\\\\", "\\")
            if "\\\\" in tail:
                import re
                tail = re.sub(r"\\{2,}", r"\\", tail)
            cleaned = cleaned[:offset] + tail
        cleaned = ntpath.normpath(cleaned)
        return (cleaned.rstrip("\\") if len(cleaned) > 3 else cleaned).casefold()
    return os.path.normpath(raw)


def process_held_lock(path: str) -> InstanceLock | None:
    """Return an active non-service ``InstanceLock`` held by this process for ``path``, if any."""
    key = canonical_lock_key(path)
    if not key:
        return None
    with _PROCESS_LOCKS_LOCK:
        bucket = _PROCESS_HELD_LOCKS.get(key)
        candidates = tuple(bucket) if bucket else ()
    for item in candidates:
        if not item._service_owned and item.held:
            return item
    return None


class InstanceLock:
    """Held cross-OS single-instance daemon persistence lock."""

    def __init__(
        self, path: str, backend: str, releaser: Callable[[], None], *,
        service_owned: bool = False, verifier: Callable[[], None] | None = None,
    ) -> None:
        self.path, self.backend = path, backend
        self._releaser: Callable[[], None] | None = releaser
        self._verifier: Callable[[], None] | None = verifier
        self._lock, self._held = threading.Lock(), True
        self._service_owned = bool(service_owned)
        self._release_listeners: list[Callable[[InstanceLock | None], None]] = []
        self._handoff_listener: Callable[[InstanceLock | None], None] | None = None
        self._lock_key = canonical_lock_key(path)
        if self._lock_key:
            with _PROCESS_LOCKS_LOCK:
                bucket = _PROCESS_HELD_LOCKS.get(self._lock_key)
                if bucket is None:
                    bucket = weakref.WeakSet()
                    _PROCESS_HELD_LOCKS[self._lock_key] = bucket
                bucket.add(self)

    def mark_service_owned(self) -> None:
        """Mark this lock as owned by a composition service rather than an outer supervisor."""
        with self._lock:
            self._service_owned = True

    @property
    def held(self) -> bool:
        with self._lock:
            return self._held

    @property
    def has_verifier(self) -> bool:
        with self._lock:
            return self._held and self._verifier is not None

    def verify_held(self) -> bool:
        """Serialize handle verification and DACL repair with release. Return False once released."""
        with self._lock:
            if not self._held:
                return False
            if self._verifier is not None:
                self._verifier()
            return True

    def add_release_listener(self, callback: Callable[[InstanceLock | None], None], *, take_ownership: bool = False) -> bool:
        """One listener may take ownership on release without dropping the underlying OS lock."""
        with self._lock:
            if not self._held:
                return False
            if take_ownership:
                if self._handoff_listener is not None:
                    return False
                self._handoff_listener = callback
            else:
                self._release_listeners.append(callback)
            return True

    def remove_release_listener(self, callback: Callable[[InstanceLock | None], None]) -> None:
        with self._lock:
            if self._handoff_listener is callback:
                self._handoff_listener = None
            self._release_listeners = [cb for cb in self._release_listeners if cb is not callback]

    def release(self) -> None:
        with self._lock:
            if not self._held:
                return
            self._held = False
            releaser, self._releaser = self._releaser, None
            verifier, self._verifier = self._verifier, None
            handoff_cb, self._handoff_listener = self._handoff_listener, None
            listeners, self._release_listeners = self._release_listeners, []
        if self._lock_key:
            with _PROCESS_LOCKS_LOCK:
                bucket = _PROCESS_HELD_LOCKS.get(self._lock_key)
                if bucket is not None:
                    bucket.discard(self)
                    if not bucket:
                        _PROCESS_HELD_LOCKS.pop(self._lock_key, None)
        if handoff_cb is None and not listeners:
            if releaser is not None:
                releaser()
            return
        handed_off: InstanceLock | None = None
        if handoff_cb is not None and releaser is not None:
            handed_off = InstanceLock(
                path=self.path, backend=self.backend, releaser=releaser, service_owned=True, verifier=verifier,
            )
            releaser = None
        calls: list[tuple[Any, tuple[Any, ...]]] = [] if releaser is None else [(releaser, ())]
        if handoff_cb is not None:
            calls.append((handoff_cb, (handed_off,)))
        calls.extend((callback, (None,)) for callback in listeners)
        failed: BaseException | None = None
        for call, args in calls:  # each one runs, whatever an earlier one raised
            try:
                call(*args)
            except BaseException as exc:  # noqa: BLE001 - the releaser's error or the first interruption is raised below
                if args and args[0] is not None and isinstance(exc, Exception):
                    calls.append((args[0].release, ()))  # never orphan a transferred OS lock handle
                if failed is None and not (args and isinstance(exc, Exception)):
                    failed = exc
        if failed is not None:
            raise failed

    def __enter__(self) -> InstanceLock: return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        self.release()
        return False


def normalize_platform(platform: str | None = None) -> str:
    """Normalize a platform identifier to ``linux``, ``darwin``, or ``win32``."""
    raw = sys.platform if platform is None else platform
    if type(raw) is not str or not (stripped := raw.strip()):
        raise PersistenceRefused("request_invalid", "platform_invalid", "platform must be a non-empty string")
    low = stripped.lower()
    return low if low in ("darwin", "win32") else "linux"


def _win32_join(parent: str, name: str) -> str:
    return parent + name if parent.endswith("\\") else parent + "\\" + name


def _validate_posix_path(path: object) -> str:
    if type(path) is not str or not path or "\x00" in path or not path.startswith("/") or path == "/":
        raise PersistenceRefused("request_invalid", "path_refused", "path must be a normalized absolute POSIX path")
    trimmed = path.rstrip("/")
    dot_segment = "/." in trimmed and ("/./" in trimmed or "/../" in trimmed or trimmed.endswith(("/.", "/..")))
    if not trimmed or "//" in trimmed or dot_segment:
        raise PersistenceRefused("request_invalid", "path_refused", "path must not contain empty, '.', or '..' segments")
    try:
        os.fsencode(trimmed)
    except UnicodeEncodeError as exc:
        raise PersistenceRefused("request_invalid", "path_refused", str(exc)) from None
    return trimmed


def _validate_lock_name(name: object) -> str:
    if type(name) is not str or name in ("", ".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise PersistenceRefused("request_invalid", "path_refused", "lock_name must be a single safe filename")
    return name


def _map_win32_refusal(exc: Any) -> PersistenceRefused:
    reason = exc.reason
    code = "unavailable" if reason in _WIN32_UNAVAILABLE else ("request_invalid" if reason in _WIN32_INVALID else "scope_refused")
    return PersistenceRefused(code, reason, reason)


class _LocalAppDataProxy:
    """Delegates Win32 API calls to ``inner`` while pinning ``local_appdata()``."""

    def __init__(self, inner: object, local_appdata: str) -> None: self._inner, self._local_appdata = inner, local_appdata
    def local_appdata(self) -> str: return self._local_appdata
    def __getattr__(self, name: str) -> Any: return getattr(self._inner, name)


class HostPersistence:
    """Abstract cross-OS host persistence policy and capability descriptor."""

    platform, supervisor, lock_backend = "linux", "systemd_user", "posix_flock"
    acl_backend, runtime_dir_strategy, cli_gate_status = "posix_0700", "xdg_runtime_or_run_user_uid", "active"
    lock_filename = POSIX_LOCK_NAME

    def describe_host(self) -> dict[str, Any]:
        """Return a JSON-safe capability descriptor without spawning subprocesses or mutating disk."""
        return {
            "platform": self.platform, "supervisor": self.supervisor, "lock_backend": self.lock_backend,
            "acl_backend": self.acl_backend, "runtime_dir_strategy": self.runtime_dir_strategy,
            "cli_gate_status": self.cli_gate_status, "lock_filename": self.lock_filename,
            "native_host": normalize_platform(sys.platform) == self.platform,
        }

    def expected_lock_path(self, state_dir: str, *, api: object | None = None) -> str:
        """Return the canonical single-instance lock file path for ``state_dir`` without disk I/O."""
        return os.path.join(os.path.normpath(state_dir), self.lock_filename)

    def plan_service(self, action: str = "install", **kwargs: Any) -> ServicePlan: raise NotImplementedError
    def verify_state_root(self, path: str | None = None, **kwargs: Any) -> StateRootCheck: raise NotImplementedError
    def acquire_instance_lock(self, state_dir: str | None = None, **kwargs: Any) -> InstanceLock: raise NotImplementedError

    def verify_and_acquire_lock(
        self, state_dir: str | None = None, *, create: bool = True, repair: bool = True,
        service_owned: bool = False, **kwargs: Any,
    ) -> tuple[StateRootCheck, InstanceLock]:
        """Verify the state root and acquire the single-instance lock in one operation."""
        checked = self.verify_state_root(state_dir, create=create, repair=repair, **kwargs)
        lock = self.acquire_instance_lock(checked.path, service_owned=service_owned, **kwargs)
        return checked, lock


class _PosixPersistence(HostPersistence):
    """Shared POSIX 0700 state root verification and dir_fd + flock instance locking."""

    def _open_verified_dir_fd(
        self, path: str | None, *, create: bool = False, repair: bool = False,
    ) -> tuple[int, StateRootCheck]:
        clean = _validate_posix_path(path)
        if not (hasattr(os, "geteuid") and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")):
            raise PersistenceRefused("unavailable", "posix_platform_required", "POSIX directory checks require geteuid/O_DIRECTORY/O_NOFOLLOW")
        if create:
            try:
                os.mkdir(clean, 0o700)
            except FileExistsError:
                pass
            except OSError as exc:
                raise PersistenceRefused("scope_refused", "state_dir_unavailable", f"{type(exc).__name__}: {exc}") from None
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(clean, flags)
        except FileNotFoundError:
            raise PersistenceRefused("unavailable", "state_dir_missing", f"{clean} does not exist") from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PersistenceRefused("scope_refused", "symlink_refused", f"{clean} is a symbolic link") from None
            if exc.errno == errno.ENOTDIR:
                with contextlib.suppress(OSError):
                    if stat.S_ISLNK(os.lstat(clean).st_mode):
                        raise PersistenceRefused("scope_refused", "symlink_refused", f"{clean} is a symbolic link") from None
                raise PersistenceRefused("scope_refused", "not_a_directory", f"{clean} is not a directory") from None
            raise PersistenceRefused("scope_refused", "state_dir_unavailable", f"{type(exc).__name__}: {exc}") from None
        try:
            info, uid = os.fstat(fd), os.geteuid()
            if not stat.S_ISDIR(info.st_mode):
                raise PersistenceRefused("scope_refused", "not_a_directory", f"{clean} is not a directory")
            if info.st_uid != uid:
                raise PersistenceRefused("scope_refused", "owner_mismatch", f"{clean} is owned by another user")
            repaired = False
            if stat.S_IMODE(info.st_mode) != 0o700:
                if not repair:
                    raise PersistenceRefused("scope_refused", "state_dir_mode", f"{clean} mode is {oct(stat.S_IMODE(info.st_mode))}; expected 0o700")
                try:
                    os.fchmod(fd, 0o700)
                    info = os.fstat(fd)
                except OSError as exc:
                    raise PersistenceRefused("scope_refused", "state_dir_mode", f"{type(exc).__name__}: {exc}") from None
                if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != uid:
                    raise PersistenceRefused("scope_refused", "state_dir_mode", f"{clean} could not be secured to 0o700")
                repaired = True
            return fd, StateRootCheck(self.platform, clean, self.acl_backend, True, repaired, str(uid))
        except BaseException:
            os.close(fd)
            raise

    def verify_state_root(self, path: str | None = None, *, create: bool = False, repair: bool = False) -> StateRootCheck:
        dir_fd, checked = self._open_verified_dir_fd(path, create=create, repair=repair)
        os.close(dir_fd)
        return checked

    def _acquire_with_check(
        self, state_dir: str | None = None, *, lock_name: str = POSIX_LOCK_NAME,
        create: bool = True, repair: bool = False, service_owned: bool = False,
    ) -> tuple[StateRootCheck, InstanceLock]:
        name = _validate_lock_name(lock_name)
        try:
            import fcntl
        except ImportError:
            raise PersistenceRefused("unavailable", "flock_unavailable", "fcntl.flock is unavailable on this host") from None
        dir_fd, checked = self._open_verified_dir_fd(state_dir, create=create, repair=repair)
        lock_path = os.path.join(checked.path, name)
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            try:
                fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                reason = "symlink_refused" if exc.errno == errno.ELOOP else "lock_open_failed"
                raise PersistenceRefused("scope_refused", reason, f"{type(exc).__name__}: {exc}") from None
        finally:
            os.close(dir_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise PersistenceRefused("scope_refused", "not_regular", f"{lock_path} is not a regular file")
            if info.st_uid != os.geteuid():
                raise PersistenceRefused("scope_refused", "owner_mismatch", f"{lock_path} is owned by another user")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)  # under the lock, as win32.lock reads it: until then the name could be linked or deleted
            if getattr(info, "st_nlink", 1) != 1:
                raise PersistenceRefused("scope_refused", "lock_hard_linked", f"{lock_path} does not have exactly one name")
            if info.st_mode & 0o077:  # after the link check: the mode would change under the other name too
                os.fchmod(fd, 0o600)
        except BaseException as exc:
            os.close(fd)
            if isinstance(exc, BlockingIOError):
                raise PersistenceRefused("scope_refused", "already_running", f"instance lock held at {lock_path}") from None
            if isinstance(exc, OSError):
                raise PersistenceRefused("unavailable", "lock_failed", f"{type(exc).__name__}: {exc}") from None
            raise

        def _release() -> None:
            try:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)

        lock = InstanceLock(path=lock_path, backend=self.lock_backend, releaser=_release, service_owned=service_owned)
        return checked, lock

    def acquire_instance_lock(
        self, state_dir: str | None = None, *, lock_name: str = POSIX_LOCK_NAME, create: bool = True, service_owned: bool = False,
    ) -> InstanceLock:
        return self._acquire_with_check(state_dir, lock_name=lock_name, create=create, service_owned=service_owned)[1]

    def verify_and_acquire_lock(
        self, state_dir: str | None = None, *, create: bool = True, repair: bool = True,
        lock_name: str = POSIX_LOCK_NAME, service_owned: bool = False, **_: Any,
    ) -> tuple[StateRootCheck, InstanceLock]:
        return self._acquire_with_check(state_dir, lock_name=lock_name, create=create, repair=repair, service_owned=service_owned)


def _plan_args(exec_args: object, **paths: object) -> tuple[Any, ...]:
    """The plan's argument vector; a path with the ``..`` that ``_validate_posix_path`` refuses is refused here first."""
    for kind, path in paths.items():
        if type(path) is str and ".." in path and (
            path == ".." or path.startswith("../") or path.endswith("/..") or "/../" in path
        ):
            raise PersistenceRefused("request_invalid", kind, "path must not contain '..' segments")
    if exec_args is not None and type(exec_args) is not tuple and type(exec_args) is not list:
        raise PersistenceRefused("request_invalid", "exec_args", "a tuple or a list: tuple('/bin/x') would run '/'")
    return DEFAULT_POSIX_EXEC if exec_args is None else tuple(exec_args)


def _check_posix_plan_path(value: object, kind: str, what: str) -> str:
    if type(value) is not str or not value.startswith("/") or "\x00" in value or "\n" in value or "\r" in value:
        raise PersistenceRefused("request_invalid", kind, f"{what} is an absolute path on one line")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise PersistenceRefused("request_invalid", kind, f"{what} must be valid UTF-8") from None
    return value


class LinuxPersistence(_PosixPersistence):
    """Linux host persistence using systemd user units, 0700 dirs, and flock."""

    platform, supervisor, lock_backend = "linux", "systemd_user", "posix_flock"
    acl_backend, runtime_dir_strategy, cli_gate_status = "posix_0700", "xdg_runtime_or_run_user_uid", "active"
    lock_filename = POSIX_LOCK_NAME

    def plan_service(
        self, action: str = "install", *, exec_args: tuple[str, ...] | None = None, state_home: str | None = None, **_: Any,
    ) -> ServicePlan:
        from recursion_core.hostos._persistence_helpers import linux_plan
        return linux_plan(_module, self, action, exec_args, state_home)


class DarwinPersistence(_PosixPersistence):
    """macOS host persistence using LaunchAgent plists, 0700 dirs, and flock."""

    platform, supervisor, lock_backend = "darwin", "launchd_agent", "posix_flock"
    acl_backend, runtime_dir_strategy, cli_gate_status = "posix_0700", "xdg_runtime_or_tmp_recursion_uid", "staged_via_hostos"
    lock_filename = POSIX_LOCK_NAME

    def plan_service(
        self, action: str = "install", *, exec_args: tuple[str, ...] | None = None, uid: int = 501,
        label: str = _DEFAULT_DARWIN_LABEL, state_home: str | None = None, log_dir: str | None = None, plist: str | None = None, **_: Any,
    ) -> ServicePlan:
        from recursion_core.hostos._persistence_helpers import darwin_plan
        return darwin_plan(_module, self, action, exec_args, uid, label, state_home, log_dir, plist)


def _win32_state_path(raw: object, expected: str | None = None) -> str:
    if type(raw) is not str or not raw:
        raise _win32.Win32Refused("localappdata_missing")
    state = _win32_join(_win32.normalize_windows_path(raw), WIN32_STATE_NAME)
    if expected is not None and state.casefold() != expected.casefold():
        raise PersistenceRefused("request_invalid", "path_mismatch", f"expected {expected}, got {state}")
    return state


class Win32Persistence(HostPersistence):
    """Windows host persistence using protected owner-only DACLs and LockFileEx."""

    platform, supervisor, lock_backend = "win32", "win32_user_lock", "win32_lockfile_ex"
    acl_backend, runtime_dir_strategy, cli_gate_status = "win32_protected_dacl", "localappdata_recursion_dacl", "staged_via_hostos"
    lock_filename = WIN32_LOCK_NAME

    @staticmethod
    def _split_local_parent(path: str) -> tuple[str, str]:
        normalized = _win32.normalize_windows_path(path)
        root, names = _win32.win32_split_root(normalized)
        if names and names[-1].casefold() == WIN32_STATE_NAME.casefold():
            parent = root + "\\".join(names[:-1]) if len(names) > 1 else root
            return parent, normalized
        return normalized, _win32_join(normalized, WIN32_STATE_NAME)

    def expected_lock_path(self, state_dir: str, *, api: object | None = None) -> str:
        """Return the Windows single-instance lock path for ``state_dir`` (or injected ``api``)."""
        raw = api.local_appdata() if api is not None else state_dir  # type: ignore[attr-defined]
        try:
            _, expected_state = self._split_local_parent(raw)
        except _win32.Win32Refused as exc:
            raise _map_win32_refusal(exc) from None
        return _win32_join(expected_state, self.lock_filename)

    def _bind_api(self, path: str | None, api: object | None) -> tuple[object, str | None]:
        try:
            real = _win32.win32_backend(api)
            if path is None:
                return real, None
            parent, expected_state = self._split_local_parent(path)
        except _win32.Win32Refused as exc:
            raise _map_win32_refusal(exc) from None
        return (real, expected_state) if api is not None else (_LocalAppDataProxy(real, parent), expected_state)

    @staticmethod
    def _require_dir_probe(seen: Any) -> None:
        if seen.is_reparse:
            raise _win32.Win32Refused("reparse_point")
        if not seen.is_dir:
            raise _win32.Win32Refused("path_refused")

    def plan_service(
        self, action: str = "install", *, local_appdata: str | None = None,
        user_sid: str | None = None, api: object | None = None, **_: Any,
    ) -> ServicePlan:
        if action not in _VALID_ACTIONS:
            raise PersistenceRefused("request_invalid", "action", repr(action))
        try:
            raw_local = local_appdata if local_appdata is not None else (
                api.local_appdata() if api is not None else os.environ.get("LOCALAPPDATA", "")  # type: ignore[attr-defined]
            )
            state_dir = _win32_state_path(raw_local)
            sid = user_sid if user_sid is not None else (api.current_user_sid() if api is not None else None)  # type: ignore[attr-defined]
            sddl = _win32.protected_sddl(sid) if sid is not None else ""
        except _win32.Win32Refused as exc:
            raise _map_win32_refusal(exc) from None
        return ServicePlan(self.platform, self.supervisor, action, WIN32_LOCK_NAME, (), "win32_state_dacl",
                           sddl, state_dir, _win32_join(state_dir, WIN32_LOCK_NAME), self.cli_gate_status)

    def verify_state_root(
        self, path: str | None = None, *, create: bool = False, repair: bool = False, api: object | None = None,
    ) -> StateRootCheck:
        real, expected_state = self._bind_api(path, api)
        try:
            return self._verify_state_dir(real, expected_state=expected_state, create=bool(create), repair=bool(repair))
        except _win32.Win32Refused as exc:
            raise _map_win32_refusal(exc) from None
        except OSError as exc:
            raise PersistenceRefused("unavailable", "state_dir_unavailable", f"{type(exc).__name__}: {exc}") from None

    def _verify_state_dir(self, real: Any, *, expected_state: str | None, create: bool, repair: bool) -> StateRootCheck:
        sid, raw_root = real.current_user_sid(), real.local_appdata()
        sddl = _win32.protected_sddl(sid)
        state = _win32_state_path(raw_root, expected_state)
        probe_attrs = getattr(real, "probe_attributes", None)
        folder_probe = probe_attrs if callable(probe_attrs) else real.describe
        root, names = _win32.win32_split_root(state)
        handle = real.open_root(root)
        try:
            self._require_dir_probe(folder_probe(handle))
            for name in names[:-1]:
                previous, handle = handle, real.open_dir(handle, name)
                real.release_handle(previous)
                if handle is None:
                    raise _win32.Win32Refused("localappdata_missing")
                self._require_dir_probe(folder_probe(handle))
            parent, handle = handle, None
            try:
                handle = real.open_dir(parent, names[-1])
                if handle is None:
                    if not create:
                        raise PersistenceRefused("unavailable", "state_dir_missing", f"{state} does not exist")
                    try:
                        handle = real.create_dir(parent, names[-1], sddl)
                    except FileExistsError:
                        handle = real.open_dir(parent, names[-1])
                    if handle is None:
                        raise _win32.Win32Refused("path_refused")
            finally:
                real.release_handle(parent)
            seen = real.describe(handle)
            self._require_dir_probe(seen)
            if (seen.owner or "").upper() != sid.upper():
                raise _win32.Win32Refused("owner_mismatch")
            repaired = not _win32.user_only_dacl(seen.dacl, sid)
            if repaired:
                if not repair:
                    raise _win32.Win32Refused("dacl_refused")
                _win32.win32_check_owned(real, handle, sid, sddl, seen=seen)
            return StateRootCheck(self.platform, state, self.acl_backend, True, repaired, sid)
        finally:
            if handle is not None:
                real.release_handle(handle)

    @staticmethod
    def _make_verifier(lock: _win32.UserLock) -> Callable[[], None]:
        def _verify() -> None:
            try:
                lock.verify_held()
            except _win32.Win32Refused as exc:
                raise _map_win32_refusal(exc) from None
            except OSError as exc:
                raise PersistenceRefused("unavailable", "lock_failed", f"{type(exc).__name__}: {exc}") from None

        return _verify

    def acquire_instance_lock(
        self, state_dir: str | None = None, *, api: object | None = None, service_owned: bool = False, **_: Any,
    ) -> InstanceLock:
        real, _ = self._bind_api(state_dir, api)
        try:
            lock = _win32.UserLock(real).acquire()
        except _win32.Win32Refused as exc:
            raise _map_win32_refusal(exc) from None
        except OSError as exc:
            raise PersistenceRefused("unavailable", "lock_failed", f"{type(exc).__name__}: {exc}") from None
        return self._wrap_lock(lock, service_owned)

    def _wrap_lock(self, lock: _win32.UserLock, service_owned: bool) -> InstanceLock:
        return InstanceLock(path=lock.path or "", backend=self.lock_backend, releaser=lock.release,
                            service_owned=service_owned, verifier=self._make_verifier(lock))

    def verify_and_acquire_lock(
        self, state_dir: str | None = None, *, create: bool = True, repair: bool = True,
        api: object | None = None, service_owned: bool = False, **_: Any,
    ) -> tuple[StateRootCheck, InstanceLock]:
        if not (create and repair):
            checked = self.verify_state_root(state_dir, create=create, repair=repair, api=api)
            lock = self.acquire_instance_lock(state_dir, api=api, service_owned=service_owned)
            return checked, lock
        real, expected_state = self._bind_api(state_dir, api)
        reason = "state_dir_unavailable"
        try:
            if api is not None and expected_state is not None:
                _win32_state_path(real.local_appdata(), expected_state)  # type: ignore[attr-defined]
            state_path, folder, _dir_sid, state_repaired = _win32.win32_open_state_dir_checked(real)
            reason = "lock_failed"
            lock = _win32.UserLock(real).acquire_in_state_dir(real, state_path, folder, state_repaired=state_repaired)
        except _win32.Win32Refused as exc:
            raise _map_win32_refusal(exc) from None
        except OSError as exc:
            raise PersistenceRefused("unavailable", reason, f"{type(exc).__name__}: {exc}") from None
        checked = StateRootCheck(
            self.platform, lock.state_path or "", self.acl_backend, True, bool(lock.state_repaired), lock.owner or "",
        )
        return checked, self._wrap_lock(lock, service_owned)


def persistence_for(platform: str | None = None) -> HostPersistence:
    """Return the ``HostPersistence`` backend for ``platform`` (current host when omitted)."""
    norm = normalize_platform(platform)
    return DarwinPersistence() if norm == "darwin" else (Win32Persistence() if norm == "win32" else LinuxPersistence())


def describe_host(platform: str | None = None) -> dict[str, Any]:
    """Return a JSON-safe cross-OS host persistence capability descriptor."""
    return persistence_for(platform).describe_host()


_LAZY_LOCK = threading.Lock()
_WIN32_EXPORTS = frozenset((
    "UserLock", "Win32Refused", "win32_backend", "win32_check_owned", "normalize_windows_path",
    "win32_open_state_dir_checked", "protected_sddl", "win32_split_root", "user_only_dacl",
))
_LAZY_EXPORTS = _WIN32_EXPORTS | frozenset(("plistlib", "daemon_launchd", "daemon_unit", "InstallRefused", "plan_commands_linux"))


def __dir__() -> list[str]:
    return sorted(set(globals()) | _LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _WIN32_EXPORTS:
        from recursion_core import win32
        from recursion_core.win32 import paths
        value = getattr(win32, name) if name in ("UserLock", "Win32Refused") else getattr(paths, name.removeprefix("win32_"))
        return globals().setdefault(name, value)
    if name not in _LAZY_EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        if name == "plistlib":
            import plistlib as value
        elif name == "daemon_launchd":
            from recursion_core.daemon_install import launchd as value
        elif name == "daemon_unit":
            from recursion_core.daemon_install import unit as value
        elif name == "InstallRefused":
            from recursion_core.daemon_install.errors import InstallRefused as value
        else:
            from recursion_core.daemon_install.install import plan_commands as value
        return globals().setdefault(name, value)
