"""``recursiond up``: start the per-user unit and wait for its control socket.

The systemctl runner is injected. The default runner is ``systemctl`` with one of the two
argument lists below and no others; a test passes its own runner, and this module does not
have to be the process that starts the user manager. ``up`` never reports ``ok`` unless the
socket accepts a connection within the bound. A doctor check in state ``fail`` refuses
before any call, except ``daemon.socket``: that check is fail until the unit is listening,
which is the condition the wait exists for. Unknown is not a fail.

Success prints ``{"code": "ok", "gui": "http://127.0.0.1:8765"}``. ``8765`` is the daemon's
default ``--gui-port`` (``daemon/__main__.py``) on ``127.0.0.1``. How a GUI token reaches a
fresh user is not decided here, so the address is the URL only.
"""

from __future__ import annotations

import math
import os
import stat
import struct
import subprocess
import sys
import time

from recursion_core.daemon_install import UNIT_NAME

EXIT_OK, EXIT_REFUSED = 0, 1
# The daemon's default loopback GUI (daemon/__main__.py ``--gui-port``, gui.LoopbackGUI).
GUI = "http://127.0.0.1:8765"
SOCKET_BOUND_S = 5.0
RELOAD = ("--user", "daemon-reload")
ENABLE = ("--user", "enable", "--now", UNIT_NAME)
DISABLE = ("--user", "disable", "--now", UNIT_NAME)
_COMMANDS = (RELOAD, ENABLE)
_ALLOWED_COMMANDS = (RELOAD, ENABLE, DISABLE)
# ``daemon.socket`` is fail while nothing is listening. ``up`` is what makes it listen.
_SOCKET_CHECK = "daemon.socket"
_VALID_CHECK_STATES = frozenset({"ok", "warn", "fail", "unknown"})
_STICKY_SYSTEM_STORES = frozenset({"/nix/store", "/gnu/store"})
_DEFAULT_SUBPROCESS_RUN = subprocess.run
_SYSTEMCTL_POSIX_ENV_KEYS = (
    "HOME",
    "USER",
    "LOGNAME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMD_PAGER",
    "SYSTEMD_COLORS",
)
_SYSTEMCTL_WIN32_ENV_KEYS = ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE")


def _finite_positive_budget(bound_s: object) -> bool:
    if type(bound_s) not in (int, float):
        return False
    try:
        return bound_s > 0 and math.isfinite(bound_s)
    except OverflowError:
        return False


def _rollback_unit(runner) -> str:
    try:
        result = runner(list(DISABLE))
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:  # noqa: BLE001 - rollback errors must not suppress the JSON response
        return "failed"
    return "ok" if result is None or (type(result) is int and result == 0) else "failed"


def command(*, out=None, runner=None, report=None, bound_s=SOCKET_BOUND_S, socket_wait=None,
            environ=None, rollback_on_unconfirmed: bool = False) -> int:
    """Print one JSON object and return 0 only when the socket answered.

    ``runner`` receives each argument list in ``_COMMANDS`` and returns 0 (or None) on
    success. ``report`` is a doctor report; None runs ``doctor.run(None)``. ``socket_wait``
    is ``wait_for_socket`` unless a test passes its own. ``KeyboardInterrupt`` and
    ``SystemExit`` propagate. A second call does the same work again and returns its own
    answer.
    """

    out = sys.stdout if out is None else out
    if not sys.platform.startswith("linux"):
        _emit(out, {"code": "platform_unsupported",
                    "detail": f"recursiond up runs on Linux (a systemd user service); this system is {sys.platform}"})
        return EXIT_REFUSED
    if not _finite_positive_budget(bound_s):
        _emit(out, {"code": "unconfirmed", "detail": "the socket wait bound must be finite and positive"})
        return EXIT_REFUSED
    use_default_runner = runner is None
    environ = _environ(environ)
    runner = (lambda args: run_systemctl(args, environ=environ)) if use_default_runner else runner
    socket_wait = wait_for_socket if socket_wait is None else socket_wait
    should_rollback = bool(rollback_on_unconfirmed)
    if report is None:
        import recursion_core.setup.doctor as doctor
        report = doctor.run(None)
    failed = blocking_fails(report)
    if failed is None:
        _emit(out, {"code": "doctor_failed", "detail": "doctor returned no report"})
        return EXIT_REFUSED
    if failed:
        _emit(out, {"code": "doctor_failed", "detail": "doctor has a fail", "failed": failed})
        return EXIT_REFUSED
    for args in _COMMANDS:
        try:
            result = runner(list(args))
        except (KeyboardInterrupt, SystemExit):
            raise
        except (OSError, subprocess.SubprocessError) as exc:
            _emit(out, {"code": "systemctl_failed", "command": list(args),
                        "detail": f"{type(exc).__name__}: {exc}"})
            return EXIT_REFUSED
        if result is not None and (type(result) is not int or result != 0):
            _emit(out, {"code": "systemctl_failed", "command": list(args),
                        "detail": f"systemctl exited {result}"})
            return EXIT_REFUSED
    try:
        path = socket_path(environ)
        answered = bool(socket_wait(path, bound_s))
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # naming the socket, or the wait itself, did not answer
        answer = {"code": "unconfirmed", "detail": f"{type(exc).__name__}: {exc}"}
        if should_rollback:
            answer["rollback"] = _rollback_unit(runner)
        _emit(out, answer)
        return EXIT_REFUSED
    if not answered:
        answer = {"code": "unconfirmed", "socket": path,
                  "detail": f"the control socket did not answer within {bound_s:g} seconds"}
        if should_rollback:
            answer["rollback"] = _rollback_unit(runner)
        _emit(out, answer)
        return EXIT_REFUSED
    _emit(out, {"code": "ok", "gui": GUI})
    return EXIT_OK


def blocking_fails(report):
    """Check ids in state ``fail``, other than ``daemon.socket``. None when ``report`` has no valid check list."""

    if type(report) is not dict:
        return None
    checks = report.get("checks")
    if type(checks) is not list or not checks:
        return None
    failed = []
    for check in checks:
        if type(check) is not dict:
            return None
        check_id = check.get("id")
        raw_state = check.get("state")
        if type(check_id) is not str or not check_id.strip() or type(raw_state) is not str:
            return None
        state = raw_state.strip().lower()
        if state not in _VALID_CHECK_STATES:
            return None
        if state == "fail" and check_id != _SOCKET_CHECK:
            failed.append(check_id)
    return failed


def _systemctl_env(environ=None) -> dict[str, str]:
    """Scrubbed environment with PATH holding only absolute entries."""

    src = _environ(environ)
    keys = _SYSTEMCTL_WIN32_ENV_KEYS if os.name == "nt" else _SYSTEMCTL_POSIX_ENV_KEYS
    env = {key: src[key] for key in keys if key in src and type(src[key]) is str}
    path = src.get("PATH", os.defpath)
    if type(path) is not str:
        path = os.defpath
    env["PATH"] = os.pathsep.join(e for e in path.split(os.pathsep) if e and os.path.isabs(e))
    return env


def _root_owned_ancestors(path: str) -> bool:
    """True when ``path`` and all directory ancestors up to root are root-owned and unmodifiable by users."""
    cur = os.path.abspath(path)
    seen: set[str] = set()
    while True:
        if cur in seen:
            return False
        seen.add(cur)
        try:
            lst = os.lstat(cur)
            st = os.stat(cur)
        except (OSError, ValueError):
            return False
        if lst.st_uid != 0 or st.st_uid != 0:
            return False
        if st.st_mode & stat.S_IWOTH:
            return False
        if st.st_mode & stat.S_IWGRP:
            if not (cur in _STICKY_SYSTEM_STORES and (st.st_mode & stat.S_ISVTX)):
                return False
        parent = os.path.dirname(cur)
        if parent == cur:
            return True
        cur = parent


def _trusted_systemctl_binary(entry: str, candidate: str) -> bool:
    try:
        dir_lst = os.lstat(entry)
        dir_st = os.stat(entry)
        bin_lst = os.lstat(candidate)
        bin_st = os.stat(candidate)
        real_bin = os.path.realpath(candidate)
        real_parent = os.path.dirname(real_bin)
        parent_st = os.stat(real_parent)
    except (OSError, ValueError):
        return False
    if not (stat.S_ISDIR(dir_st.st_mode) and stat.S_ISREG(bin_st.st_mode) and stat.S_ISDIR(parent_st.st_mode)):
        return False
    if (
        (dir_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
        or (bin_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
        or (parent_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    ):
        return False
    if dir_lst.st_uid != 0 or dir_st.st_uid != 0 or bin_lst.st_uid != 0 or bin_st.st_uid != 0 or parent_st.st_uid != 0:
        return False
    if not (bin_st.st_mode & 0o111) or not os.access(candidate, os.X_OK):
        return False
    return _root_owned_ancestors(entry) and _root_owned_ancestors(real_parent)


def _resolve_systemctl(path_env: str) -> tuple[str, str | None]:
    if os.name != "posix":
        return path_env, None
    for entry in (e for e in path_env.split(os.pathsep) if e):
        candidate = os.path.join(entry, "systemctl")
        if os.path.lexists(candidate):
            if not _trusted_systemctl_binary(entry, candidate):
                raise PermissionError(f"refusing untrusted systemctl binary: {candidate}")
            real_bin = os.path.realpath(candidate)
            return os.path.dirname(real_bin), real_bin
    return path_env, None


def _pin_systemctl_path(path_env: str) -> str:
    return _resolve_systemctl(path_env)[0]


def run_systemctl(args, *, environ=None) -> int:
    """Run ``systemctl`` with one of the allowed lists ``up`` uses. Any other list is refused."""

    argv = tuple(args)
    if argv not in _ALLOWED_COMMANDS:
        raise ValueError("up runs only daemon-reload, enable --now, and disable --now")
    env = _systemctl_env(environ)
    pinned_path, resolved_bin = _resolve_systemctl(env["PATH"])
    env["PATH"] = pinned_path
    exe = resolved_bin if (resolved_bin is not None and subprocess.run is _DEFAULT_SUBPROCESS_RUN) else "systemctl"
    done = subprocess.run([exe, *argv], check=False, timeout=60, env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return int(done.returncode)


def socket_path(environ=None) -> str:
    """The daemon's control socket (``control.client.socket_path``)."""

    from recursion_core.control.client import socket_path as control_socket_path

    return control_socket_path(_environ(environ))


def wait_for_socket(path: str, bound_s: float) -> bool:
    """True when a connection to ``path`` is accepted before ``bound_s`` seconds have passed."""

    import socket

    if not _finite_positive_budget(bound_s):
        return False
    deadline = time.monotonic() + bound_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if _try_connect(socket, path, remaining):
            return time.monotonic() <= deadline
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.05, remaining))


def _verify_socket_path(path: str) -> bool:
    try:
        parent = os.path.dirname(path) or "."
        parent_st = os.lstat(parent)
        sock_st = os.lstat(path)
    except (OSError, ValueError):
        return False
    if not stat.S_ISDIR(parent_st.st_mode) or not stat.S_ISSOCK(sock_st.st_mode):
        return False
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid):
        uid = int(geteuid())
        if parent_st.st_uid != uid or sock_st.st_uid != uid:
            return False
        if (stat.S_IMODE(parent_st.st_mode) & 0o077) != 0:
            return False
        if (stat.S_IMODE(sock_st.st_mode) & stat.S_IWOTH) != 0:
            return False
    return True


def _verify_peer_cred(socket_module, sock) -> bool:
    so_peercred = getattr(socket_module, "SO_PEERCRED", None)
    geteuid = getattr(os, "geteuid", None)
    if so_peercred is None or not callable(geteuid):
        return True
    try:
        cred_fmt = "iII"
        cred_size = struct.calcsize(cred_fmt)
        raw = sock.getsockopt(socket_module.SOL_SOCKET, so_peercred, cred_size)
        if not isinstance(raw, (bytes, bytearray)) or len(raw) < cred_size:
            return False
        _pid, peer_uid, _peer_gid = struct.unpack_from(cred_fmt, raw)
        return peer_uid == int(geteuid())
    except (OSError, struct.error, AttributeError, TypeError):
        return False


def _try_connect(socket_module, path: str, remaining: float) -> bool:
    real_socket_mod = isinstance(getattr(socket_module, "socket", None), type)
    if real_socket_mod and not _verify_socket_path(path):
        return False
    sock = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
    try:
        sock.settimeout(min(0.2, remaining))
        sock.connect(path)
        if real_socket_mod and not _verify_peer_cred(socket_module, sock):
            return False
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _environ(environ):
    import os
    return os.environ if environ is None else environ


def _emit(out, answer: dict) -> None:
    import json
    print(json.dumps(answer, sort_keys=True), file=out)
