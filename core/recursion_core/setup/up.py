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
_COMMANDS = (RELOAD, ENABLE)
# ``daemon.socket`` is fail while nothing is listening. ``up`` is what makes it listen.
_SOCKET_CHECK = "daemon.socket"
_STATES = ("ok", "warn", "fail", "unknown")  # doctor._STATES; doctor is imported only when it is run


def _finite_positive_budget(bound_s: object) -> bool:
    if type(bound_s) is not int and type(bound_s) is not float:
        return False
    try:
        return bound_s > 0 and math.isfinite(bound_s)
    except OverflowError:
        return False


def _socket_name(path: object) -> bool:
    from recursion_core.setup.open_guard import nameable

    return nameable(path) and bool(path)


def _detail(exc: Exception) -> str:
    try:
        return f"{type(exc).__name__}: {exc}"
    except Exception:
        return type(exc).__name__


def command(*, out=None, runner=None, report=None, bound_s=SOCKET_BOUND_S, socket_wait=None,
            environ=None) -> int:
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
    runner = run_systemctl if runner is None else runner
    socket_wait = wait_for_socket if socket_wait is None else socket_wait
    environ = _environ(environ)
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
    try:
        path = socket_path(environ)
        if not _socket_name(path):
            raise ValueError("invalid control socket path")
    except Exception as exc:
        _emit(out, {"code": "unconfirmed", "detail": _detail(exc)})
        return EXIT_REFUSED
    for args in _COMMANDS:
        try:
            result = runner(list(args))
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # whatever stopped the call, the command did not succeed
            _emit(out, {"code": "systemctl_failed", "command": list(args),
                        "detail": _detail(exc)})
            return EXIT_REFUSED
        if result is not None and (type(result) is not int or result != 0):  # False == 0 is no exit status
            detail = "systemctl returned an invalid exit status"
            if type(result) is int and result.bit_length() <= 32:
                detail = f"systemctl exited {result}"
            _emit(out, {"code": "systemctl_failed", "command": list(args), "detail": detail})
            return EXIT_REFUSED
    try:
        answered = socket_wait(path, bound_s) is True
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        _emit(out, {"code": "unconfirmed", "detail": _detail(exc)})
        return EXIT_REFUSED
    if not answered:
        _emit(out, {"code": "unconfirmed", "socket": path,
                    "detail": f"the control socket did not answer within {bound_s:g} seconds"})
        return EXIT_REFUSED
    _emit(out, {"code": "ok", "gui": GUI})
    return EXIT_OK


def blocking_fails(report):
    """Check ids in state ``fail``, other than ``daemon.socket``. None when ``report`` has no list of whole checks.

    A check with no name, or in a state the doctor does not give, is not read as one that did not fail.
    """

    if type(report) is not dict:
        return None
    checks = report.get("checks")
    if type(checks) is not list:
        return None
    failed = []
    for check in checks:
        if type(check) is not dict:
            return None
        name, state = check.get("id"), check.get("state")
        if type(name) is not str or not name.strip() or "\0" in name:
            return None
        if type(state) is not str or state not in _STATES:
            return None
        if state == "fail" and name != _SOCKET_CHECK:
            failed.append(name)
    return failed


def _systemctl_env() -> dict:
    """The environment with PATH holding only absolute entries: an empty or relative one names the current folder."""
    path = os.environ.get("PATH", os.defpath)
    search = os.pathsep.join(e for e in path.split(os.pathsep) if e and os.path.isabs(e))
    if not search:  # PATH="" would search the current directory.
        raise FileNotFoundError("no absolute directory on PATH for systemctl")
    return {**os.environ, "PATH": search}


def run_systemctl(args) -> int:
    """Run ``systemctl`` with one of the two lists ``up`` uses. Any other list is refused."""

    if isinstance(args, (str, bytes)):
        raise ValueError("up runs only daemon-reload and enable --now")
    argv = tuple(args)
    if any(type(arg) is not str for arg in argv) or argv not in _COMMANDS:
        raise ValueError("up runs only daemon-reload and enable --now")
    done = subprocess.run(["systemctl", *argv], check=False, timeout=60, env=_systemctl_env(),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if type(done.returncode) is not int:
        raise ValueError("systemctl returned an invalid exit status")
    return done.returncode


def socket_path(environ=None) -> str:
    """The daemon's control socket (``control.client.socket_path``)."""

    from recursion_core.control.client import socket_path as control_socket_path

    return control_socket_path(_environ(environ))


def wait_for_socket(path: str, bound_s: float) -> bool:
    """True when a connection to ``path`` is accepted before ``bound_s`` seconds have passed."""

    import socket

    if not _finite_positive_budget(bound_s) or not _socket_name(path) or not hasattr(socket, "AF_UNIX"):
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


def _try_connect(socket_module, path: str, remaining: float) -> bool:
    sock = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
    try:
        sock.settimeout(min(0.2, remaining))
        sock.connect(path)
    except OSError:
        connected = False
    except BaseException:
        try:
            sock.close()
        except OSError:
            # An error releasing the socket must not mask a connection interruption.
            pass
        raise
    else:
        connected = True
    sock.close()
    return connected


def _environ(environ):
    import os
    return os.environ if environ is None else environ


def _emit(out, answer: dict) -> None:
    import json
    print(json.dumps(answer, sort_keys=True), file=out)
