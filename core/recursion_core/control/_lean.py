"""The control CLI's lean path: ``status RUN_ID``, ``stop RUN_ID`` and ``ping``, one call each (CSL-238, PR-W1.3).

``python -m recursion_core.control`` asks ``try_run(argv)`` first. For exactly these shapes it makes the one
socket call itself and returns the exit status; for every other argv it returns None and the entry runs
``cli.run`` as before, so nothing else changes:

* ``status RUN_ID`` and ``stop RUN_ID`` (``RUN_ID`` not blank, which ``cli.run`` refuses, and not starting with
  ``-``, which argparse would read as an option) send what ``cli.main`` sends through ``SocketAPI``:
  ``run.status`` or ``run.stop`` with ``{"run_id": RUN_ID}``. The answer is printed as ``cli.main`` prints it
  (``json.dumps(result, sort_keys=True)``) and mapped to the same exit codes: 0 ok/started/stopped, 3 pending,
  4 run_unknown, 1 anything else, 130 interrupted (Ctrl-C; nothing is printed).
* ``ping`` (no other word) sends the transport's liveness op ``{"op": "ping"}`` and prints
  ``{"code": "ok", "op": "pong"}`` with exit 0 when the daemon answers ``pong``. ``cli.run`` has no ``ping``
  command: this verb is new, and it is the only argv whose answer differs from before.

When the daemon cannot be reached the answer is ``control_api_unavailable``, with the ``delivered`` and
``detail`` that ``SocketAPI`` gives, and the exit status is 1: there is never a local answer. On a platform
without the Unix transport (Windows) that is ``detail: "platform_unsupported"``, and nothing is connected.

Import discipline (``IMPORT-BUDGET.json``): this module imports ``sys``, ``os``, ``socket``, ``struct`` and
``recursion_core.control_transport.framing``, and nothing else. JSON and the deadline clock are the very
modules ``framing`` reads frames with, taken from it, so a reply is decoded, and its deadline checked, the way
the transport does. The full client and installed daemon share ``socket_directory`` below. The address checks,
peer check and transport refusals follow ``client.py``, ``hostos`` and ``control_transport/unix.py`` without
importing them.

``argv`` is read and dropped: nothing of it is kept at module level. The wire frame carries the method and
the run id given on the command line and nothing else; the environment is read only for the runtime folder.
"""

import os
import socket
import struct
import sys

from recursion_core.control_transport import framing

LEAN_VERBS = ("status", "ping", "stop")
UNAVAILABLE = "control_api_unavailable"
DEFAULT_TIMEOUT_S = 60.0  # client.DEFAULT_TIMEOUT_S: a Stop waits for its confirmation
TIMEOUT_MAX_S = 2_000_000.0  # client.TIMEOUT_MAX_S
EXIT_OK, EXIT_ERROR, EXIT_PENDING, EXIT_UNKNOWN = 0, 1, 3, 4
EXIT_INTERRUPTED = 130
EXIT = {"ok": EXIT_OK, "started": EXIT_OK, "stopped": EXIT_OK, "pending": EXIT_PENDING, "run_unknown": EXIT_UNKNOWN}

SOCKET_DIR = "recursion"
SOCKET_NAME = "control.sock"
MAX_SUN_PATH = 107  # unix._MAX_SUN_PATH: Linux sun_path is 108 bytes with its NUL
UCRED = struct.Struct("=iII")  # peercred: pid_t, uid_t, gid_t
XUCRED_PREFIX = struct.Struct("=II")
XUCRED_SIZE = 4 + 4 + 2 + 2 + 4 * 16
XUCRED_VERSION = 0
SOL_LOCAL, LOCAL_PEERCRED = 0, 0x001
# unix.BUSY_FRAME, NOT_ADMITTED_FRAME, SHARE_REASONS and READING_REASONS, as the client compares them.
BUSY_MESSAGE = {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False, "retryable": True}}
NOT_ADMITTED_MESSAGE = {"ok": False, "error": {"code": "scope_refused", "layer": "transport", "delivered": False,
                                               "retryable": False}}
BUSY_REASONS = ("peer_share_in_use", "peer_shares_in_use", "no_peer_share", "reading_full")
_RUN_VERBS = ("status", "stop")


class _Unavailable(Exception):
    """One answer of ``control_api_unavailable``, raised where it is known and printed by ``try_run``."""

    def __init__(self, delivered, detail):
        super().__init__(detail)
        self.answer = {"code": UNAVAILABLE, "delivered": delivered, "detail": detail}


class _NotLean(Exception):
    """A host the lean path does not answer for: the entry runs ``cli.run`` instead."""


class Host:
    """What the lean path reads from this machine; a test hands in a stand-in."""

    def __init__(self, environ=None, platform=None):
        self.environ = os.environ if environ is None else environ
        self.platform = sys.platform if platform is None else platform
        self.posix = os.name != "nt" and hasattr(os, "getuid")

    def getuid(self):
        return os.getuid()

    def geteuid(self):
        return os.geteuid()

    def has_unix_transport(self):
        return os.name != "nt" and hasattr(os, "geteuid") and hasattr(socket, "AF_UNIX")

    def connect(self, path, timeout_s):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout_s)
            sock.connect(path)
        except BaseException:
            sock.close()
            raise
        return sock

    def peer_uid(self, sock):
        """peercred.get_peer_cred(sock).uid: SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS, else a refusal."""
        if sock.family != getattr(socket, "AF_UNIX", None):
            raise OSError("peer credentials need an AF_UNIX socket")
        if self.platform.startswith("linux"):
            return UCRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, UCRED.size))[1]
        if self.platform == "darwin":
            raw = sock.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, XUCRED_SIZE)
            if len(raw) < XUCRED_SIZE:
                raise OSError("xucred is shorter than the LOCAL_PEERCRED layout")
            version, uid = XUCRED_PREFIX.unpack_from(raw)
            if version != XUCRED_VERSION:
                raise OSError("xucred cr_version is not XUCRED_VERSION")
            return uid
        raise OSError(f"no peer credential source on {self.platform}")

    def private_dir_state(self, path):
        """hostos._check_private_runtime's reads: None when missing, else (is_dir, uid_ok, mode_0700).

        Any other failure to open the folder raises OSError."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        return ((info.st_mode & 0o170000) == 0o040000, info.st_uid == os.geteuid(), (info.st_mode & 0o7777) == 0o700)


def shape(argv):
    """``(method, params)`` for a lean argv, else None. ``params`` is None for ``ping``."""
    argv = list(argv)  # a local copy only; nothing of argv outlives this call
    if len(argv) == 1 and argv[0] == "ping":
        return "ping", None
    if len(argv) == 2 and argv[0] in _RUN_VERBS and _plain(argv[1]):
        return f"run.{argv[0]}", {"run_id": argv[1]}
    return None


def _plain(word):
    return isinstance(word, str) and word.strip() != "" and not word.startswith("-")


def try_run(argv, *, host=None, out=None, timeout_s=DEFAULT_TIMEOUT_S):
    """Run a lean argv and return its exit status; None (nothing done, nothing printed) for any other argv."""
    found = shape(argv)
    if found is None:
        return None
    method, params = found
    try:
        result = call(method, params, host=host or Host(), timeout_s=timeout_s)
        try:
            text = framing.json.dumps(result, sort_keys=True)
        except RecursionError:  # free-threaded 3.14 reads a reply nested deeper than it can write
            result = {"code": UNAVAILABLE, "delivered": True, "detail": "daemon:invalid_reply"}
            text = framing.json.dumps(result, sort_keys=True)
        print(text, file=out or sys.stdout)
        return EXIT.get(result.get("code"), EXIT_ERROR)
    except _NotLean:
        return None
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED


def call(method, params, *, host, timeout_s=DEFAULT_TIMEOUT_S):
    """One request: what ``SocketAPI(...).call(method, params)`` answers, or the ping's answer."""
    if (type(timeout_s) is not int and type(timeout_s) is not float) or not 0 < timeout_s <= TIMEOUT_MAX_S:
        raise ValueError("timeout_s must be a positive number of seconds")
    try:
        path = socket_path(host)
    except _Unavailable as refused:
        return refused.answer
    if params is None:
        message = {"op": "ping"}
    else:
        message = {"op": "control", "method": method, "params": dict(params)}
    try:
        frame = framing.encode_frame(message)
    except framing.FrameError as err:
        return {"code": UNAVAILABLE, "delivered": False, "detail": f"not_sent:{err}"}
    except (TypeError, ValueError):
        return {"code": UNAVAILABLE, "delivered": False, "detail": "not_sent:frame_not_json"}
    try:
        reply = _exchange(path, frame, host, timeout_s)
    except _Unavailable as refused:
        return refused.answer
    if params is None:
        if reply.get("ok") is True and reply.get("op") == "pong":
            return {"code": "ok", "op": "pong"}
    else:
        result = reply.get("result") if reply.get("ok") is True else None
        if isinstance(result, dict) and isinstance(result.get("code"), str):
            return result
    error = reply.get("error")
    code = error.get("code") if isinstance(error, dict) else None
    detail = f"daemon:{code if isinstance(code, str) else 'invalid_reply'}"
    return {"code": UNAVAILABLE, "delivered": True, "detail": detail}


# -- socket selection and read-only directory checks -----------------------------------------------------
def socket_path(host):
    if not host.posix:
        raise _Unavailable(False, "platform_unsupported")
    return joined(socket_directory(host, for_client=True), SOCKET_NAME)


def _runtime_parent(host, xdg):
    if host.platform == "darwin":
        return xdg or f"/tmp/recursion-{host.getuid()}"
    if host.platform == "win32":
        raise _NotLean(host.platform)
    return xdg or f"/run/user/{host.getuid()}"


def runtime_dir(host, path=None):
    if path is None:
        path = _runtime_parent(host, (host.environ.get("XDG_RUNTIME_DIR") or "").strip())
    return _check_private_runtime(host, path) if host.platform == "darwin" else path


def socket_directory(host, *, for_client=False, check=runtime_dir):
    """Resolve the installed bind directory, with socket discovery only for clients.

    XDG names a parent on both systems. Linux otherwise uses /run/user/<uid>.
    On macOS the LaunchAgent leaves XDG unset. The daemon prepares its private
    /tmp/recursion-<uid> before binding under it, even if local-serve is
    running. Clients prefer the installed socket when both exist. A leftover
    parent alone must not hide local-serve's Application Support socket.

    The check is read-only. The full client supplies hostos' typed refusals.
    """
    xdg = (host.environ.get("XDG_RUNTIME_DIR") or "").strip()
    parent = _runtime_parent(host, xdg)
    if for_client and host.platform == "darwin" and not xdg:
        home = (host.environ.get("HOME") or "").strip()
        if home:
            local = joined(home, "Library/Application Support/Recursion/runtime")
            installed = joined(joined(parent, SOCKET_DIR), SOCKET_NAME)
            if not os.path.exists(parent) or (
                os.path.exists(joined(local, SOCKET_NAME)) and not os.path.exists(installed)
            ):
                return check(host, local)
    return joined(check(host, parent), SOCKET_DIR)


def _check_private_runtime(host, path):
    if not isinstance(path, str) or "\0" in path or not path.startswith("/") or path == "/":
        raise _Unavailable(False, "runtime_dir_refused")
    path = path.rstrip("/")
    if any(part in ("", ".", "..") for part in path.split("/")[1:]):
        raise _Unavailable(False, "runtime_dir_refused")
    try:
        if not os.fsencode(path):
            raise _Unavailable(False, "runtime_dir_refused")
    except UnicodeEncodeError:
        raise _Unavailable(False, "runtime_dir_refused") from None
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "geteuid"):
        raise _Unavailable(False, "runtime_dir_refused")
    try:
        state = host.private_dir_state(path)
    except OSError:
        raise _Unavailable(False, "runtime_dir_refused") from None
    if state is not None and not all(state):
        raise _Unavailable(False, "runtime_dir_refused")
    return path


def joined(base, name):
    """client._joined on POSIX: ``str(pathlib.Path(base) / name)``."""
    base = os.fspath(base)
    root = "//" if base.startswith("//") and not base.startswith("///") else "/" if base.startswith("/") else ""
    return root + "/".join([*(part for part in base.split("/") if part and part != "."), name])


# -- the exchange (unix.UnixControlClient, as SocketAPI uses it) ------------------------------------------
def _check_address(path):
    """unix.refuse_remote_bind for a joined socket path: the shapes such a path can take."""
    if not path or path.startswith("\0") or "\0" in path or not path.startswith("/"):
        raise _Unavailable(False, "connect:InsecureSocketPath")
    if len(os.fsencode(path)) > MAX_SUN_PATH:
        raise _Unavailable(False, "connect:InsecureSocketPath")


def _exchange(path, frame, host, timeout_s):
    _check_address(path)
    if not host.has_unix_transport():
        raise _Unavailable(False, "platform_unsupported")
    try:
        sock = host.connect(path, timeout_s)
    except OSError as err:
        raise _Unavailable(False, f"connect:{type(err).__name__}") from None
    try:
        _check_peer(sock, host)
        try:
            deadline = framing.time.monotonic() + timeout_s
            sock.settimeout(timeout_s)
            try:
                sock.sendall(frame)
            except OSError as err:
                # Not after a timeout: part of the request may have left, and the deadline has passed.
                now = framing.time.monotonic()
                if not isinstance(err, TimeoutError) and now < deadline:
                    pending = _pending_refusal(sock, min(deadline, now + 0.5))
                    if pending is not None:
                        raise pending from None
                raise
            reply = framing.read_frame(sock, deadline=deadline)
            if reply is None:
                raise ConnectionError("server closed the connection")
        except (OSError, framing.FrameError) as err:
            raise _Unavailable("unknown", f"request:{type(err).__name__}") from None
        refusal = _transport_refusal(reply)
        if refusal is not None:
            raise refusal
        return reply
    finally:
        sock.close()


def _check_peer(sock, host):
    """unix.check_peer: an unreadable or foreign uid is a refusal, and nothing is written."""
    try:
        uid = host.peer_uid(sock)
    except Exception:
        raise _Unavailable(False, "connect:PeerRefused") from None
    if type(uid) is not int or uid != host.geteuid():
        raise _Unavailable(False, "connect:PeerRefused")


def _transport_refusal(reply):
    if reply == BUSY_MESSAGE:
        return _Unavailable(False, "busy")
    error = reply.get("error")
    if (set(reply) == {"ok", "error"} and reply.get("ok") is False and isinstance(error, dict)
            and error.get("code") == "busy" and error.get("layer") == "transport" and error.get("delivered") is False
            and error.get("reason") in BUSY_REASONS and isinstance(error.get("detail"), str)):
        return _Unavailable(False, "busy")
    if reply == NOT_ADMITTED_MESSAGE:
        return _Unavailable(False, "daemon:scope_refused")
    return None


def _pending_refusal(sock, deadline):
    try:
        reply = framing.read_frame(sock, deadline=deadline)
    except (OSError, framing.FrameError):
        return None
    return _transport_refusal(reply) if reply is not None else None
