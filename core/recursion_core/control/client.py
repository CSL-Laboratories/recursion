"""Control API client over the daemon's owner-only Unix socket (CSL-798 / CSL-738 composition).

``SocketAPI.call(method, params)`` has the same shape as ``ControlAPI.call``, so the CLI (and any
other surface on this machine) prints what the daemon answered and adds nothing. One connection per
call: the transport closes a client after any failure, and a CLI makes one call.

When the daemon cannot be reached, or does not answer, the result is ``control_api_unavailable`` with
what is known about delivery. A Stop that got no answer is never reported as stopped (PRODUCT.md
d84cdd26, CSLR-D-012, section 3.4 S6 line 888):

* ``delivered: false``: nothing listened, the peer was refused, the server was at its connection
  cap, or the request could not be framed at all (over the frame cap, or not JSON: detail
  ``not_sent:<reason>``, checked before anything is connected). The request did not reach the
  control API.
* ``delivered: "unknown"``: the request was written and no complete reply came back. It may have
  been carried out; read the run's status before retrying.

On a platform without the Unix transport (Windows) every call answers ``control_api_unavailable``
with ``delivered: false`` and ``detail: "platform_unsupported"``; nothing is connected. On macOS a
runtime folder that is not the daemon's private 0700 one answers the same with
``detail: "runtime_dir_refused"``; the client only checks it, and never makes or chmods it.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

from recursion_core.control import _lean
from recursion_core.control_transport import (FrameError, PeerNotAdmitted, PlatformNotSupported, TransportBusy,
                                              TransportRefused, UnixControlClient)
from recursion_core.control_transport.framing import HEADER, decode_body, encode_frame
from recursion_core.hostos import RuntimeDirRefused, select

SOCKET_DIR = _lean.SOCKET_DIR
UNAVAILABLE = "control_api_unavailable"
# A Stop waits for the #916 procedure (about 2 s of SIGINT grace, then SIGKILL) and its confirmation;
# a start waits for the unit to launch. The reply deadline has to cover both.
DEFAULT_TIMEOUT_S = 60.0
TIMEOUT_MAX_S = 2_000_000.0  # resident.TIMEOUT_MAX_S: poll() counts milliseconds in a C int


def _joined(base, name: str) -> str:
    """``str(pathlib.Path(base) / name)`` on POSIX, without importing pathlib for one join: empty and ``.``
    names are dropped, so repeated and trailing slashes go, and a leading ``//`` (exactly two) is kept, as
    pathlib keeps it. On Windows the platform's own join, normalised: either separator, a drive and a share
    are taken as ``ntpath`` takes them."""
    if os.name == "nt":
        return os.path.normpath(os.path.join(os.fspath(base), name))
    return _lean.joined(base, name)


def socket_directory(environ=None, *, for_client: bool = False) -> str:
    """Return the installed bind directory unless a client requests discovery."""
    environ = os.environ if environ is None else environ
    if os.name == "nt" or not hasattr(os, "getuid"):
        raise PlatformNotSupported(
            "platform_unsupported: the daemon's control socket needs POSIX (AF_UNIX under the user's runtime directory)"
        )

    def check(_host, path):
        return select().runtime_dir({"XDG_RUNTIME_DIR": path}, create=False)

    return _lean.socket_directory(_lean.Host(environ), for_client=for_client, check=check)


def socket_path(environ=None) -> str:
    return _joined(socket_directory(environ, for_client=True), _lean.SOCKET_NAME)


def state_directory(environ=None) -> str:
    """The daemon's state folder, from the installer's one resolver (``daemon_install.layout.state_folder``):
    ``$XDG_STATE_HOME/recursion``, or ``~/.local/state/recursion`` when it is unset or empty.

    The daemon's start reads the same resolver (``daemon/__main__.py`` ``state_dir``), so the relay and the
    daemon name one folder. With ``environ`` given, ``HOME`` is read from it too, and a mapping with neither
    ``XDG_STATE_HOME`` nor ``HOME`` is refused: nothing then falls back to the home folder of the process.
    Every refusal is a ``ValueError`` that names the resolver's kind (``state_home_relative``,
    ``folder_untrusted``, ``platform_unsupported``), so the relay's start prints it and exits refused.
    """
    # Imported here, as daemon/__main__.py does: importing this module loads no installer code and no pathlib.
    from recursion_core.daemon_install import InstallRefused
    from recursion_core.daemon_install.layout import state_folder

    if environ is None:
        home, value = os.path.expanduser("~"), os.environ.get("XDG_STATE_HOME")
    else:
        home, value = environ.get("HOME"), environ.get("XDG_STATE_HOME")
        if not home and not value:
            raise ValueError("no state folder: neither XDG_STATE_HOME nor HOME is set")
        if not home:
            if not os.path.isabs(value):
                raise ValueError(f"no state folder: state_home_relative: XDG_STATE_HOME is {value}, a relative "
                                 "path, and HOME is not set: set XDG_STATE_HOME to an absolute path")
            # No HOME in the mapping, so no default place to compare with: the chosen place stands as its own
            # home, whose default (<chosen>/.local/state) is never the chosen place.
            home = value
    try:
        return state_folder(home, value)
    except InstallRefused as exc:
        raise ValueError(f"no state folder: {exc.kind}: {exc.detail}") from None


class SocketAPI:
    """``timeout_s`` is a number of seconds above 0 and at most ``TIMEOUT_MAX_S``; anything else is a ValueError here,
    as in ``ResidentAPI``, where it would otherwise leave ``call`` untyped, from the socket."""

    def __init__(
        self,
        path: str | None = None,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        connect=UnixControlClient,
        caller_grant: str | None = None,
    ) -> None:
        if (type(timeout_s) is not int and type(timeout_s) is not float) or not 0 < timeout_s <= TIMEOUT_MAX_S:
            raise ValueError("timeout_s must be a positive number of seconds")
        self._unavailable = "platform_unsupported"
        try:
            self.path = path if path is not None else socket_path()
        except PlatformNotSupported:  # Windows: there is no socket to name; every call answers the typed refusal
            self.path = None
        except RuntimeDirRefused:  # macOS: the runtime folder is not the daemon's private one; nothing connects
            self.path, self._unavailable = None, "runtime_dir_refused"
        self._timeout_s, self._connect, self._caller_grant = timeout_s, connect, caller_grant

    def call(self, method: str, params: dict | None = None) -> dict:
        if self.path is None:
            return {"code": UNAVAILABLE, "delivered": False, "detail": self._unavailable}
        if params is not None and not isinstance(params, Mapping):
            # The params are an object on the wire. Anything else is refused here, typed and before anything
            # is connected (the reads of #377 and #385 by DeepSeek V4.1 Flash, F9 and F6).
            return {"code": UNAVAILABLE, "delivered": False, "detail": "not_sent:params_not_object"}
        try:
            # By its items, never its truth value: a mapping that only says it is empty would be sent as {}.
            body = {} if params is None else dict(params)
        except Exception:  # noqa: BLE001 - params that cannot be read were not sent
            return {"code": UNAVAILABLE, "delivered": False, "detail": "not_sent:params_not_object"}
        message: dict = {"op": "control", "method": method, "params": body}
        if self._caller_grant is not None:
            message["caller_grant"] = self._caller_grant
        try:
            # A request the transport cannot frame is refused before any byte is written, so it was
            # not delivered; reported after the write it read as "unknown" (Nov 12 review, finding 8).
            # What is sent is this frame's own copy, as the daemon reads it: the caller may still hold, and change,
            # an object nested in the params, and a frame its reader would refuse (one key twice) is not sent.
            message = decode_body(encode_frame(message)[HEADER.size:])
        except FrameError as err:
            return {"code": UNAVAILABLE, "delivered": False, "detail": f"not_sent:{err}"}
        except (TypeError, ValueError):
            return {"code": UNAVAILABLE, "delivered": False, "detail": "not_sent:frame_not_json"}
        try:
            client = self._connect(self.path, timeout_s=self._timeout_s)
        except PlatformNotSupported:
            return {"code": UNAVAILABLE, "delivered": False, "detail": "platform_unsupported"}
        except (OSError, ValueError, TransportRefused) as err:  # ValueError: a path no socket address can carry
            return {"code": UNAVAILABLE, "delivered": False, "detail": f"connect:{type(err).__name__}"}
        try:
            reply = client.request(message)
        except TransportBusy:
            return {"code": UNAVAILABLE, "delivered": False, "detail": "busy"}
        except PeerNotAdmitted:  # refused at accept (a peer inside a run unit): no handler saw the request
            return {"code": UNAVAILABLE, "delivered": False, "detail": "daemon:scope_refused"}
        except (OSError, TransportRefused) as err:
            return {"code": UNAVAILABLE, "delivered": "unknown", "detail": f"request:{type(err).__name__}"}
        finally:
            client.close()
        result = reply.get("result") if reply.get("ok") is True else None
        if isinstance(result, dict) and isinstance(result.get("code"), str):
            return result
        error = reply.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        # The daemon saw the request and refused it before the control API (scope, bad op).
        return {"code": UNAVAILABLE, "delivered": True, "detail": f"daemon:{code if isinstance(code, str) else 'invalid_reply'}"}
