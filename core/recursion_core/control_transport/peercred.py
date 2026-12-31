"""Read the uid of the process at the other end of a connected AF_UNIX socket.

Linux (tested): ``SO_PEERCRED`` returns ``struct ucred {pid_t pid; uid_t uid; gid_t gid;}``.
macOS (fake socket on Linux; not a Mac kernel): ``LOCAL_PEERCRED`` at ``SOL_LOCAL`` returns
``struct xucred``. ``cr_version`` must be ``XUCRED_VERSION`` (0) and the buffer must cover
that layout; otherwise this raises. Any other platform raises, and the server treats a
raise as a refusal (fail closed).
"""

from __future__ import annotations

import socket
import struct
import sys

from recursion_core.control._lazy_record import lazy_dataclass

_UCRED = struct.Struct("=iII")  # pid_t, uid_t, gid_t
# xucred: u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16]
XUCRED_VERSION = 0
_XUCRED_PREFIX = struct.Struct("=II")
_XUCRED_SIZE = 4 + 4 + 2 + 2 + 4 * 16
_SOL_LOCAL = 0
_LOCAL_PEERCRED = 0x001


@lazy_dataclass(frozen=True, slots=True)
class PeerCred:
    pid: int | None
    uid: int
    gid: int | None


def valid_id(value: object) -> bool:
    # The all-ones uid/gid is the kernel's invalid-id sentinel.
    return type(value) is int and 0 <= value < 0xffffffff


def checked_cred(cred: PeerCred) -> PeerCred:
    if (type(cred) is not PeerCred or not valid_id(cred.uid)
            or (cred.gid is not None and not valid_id(cred.gid))
            or (cred.pid is not None and (type(cred.pid) is not int or not 0 < cred.pid < 2**31))):
        raise OSError("peer credentials malformed")
    return cred


def get_peer_cred(sock: socket.socket) -> PeerCred:
    if not hasattr(socket, "AF_UNIX") or sock.family is not socket.AF_UNIX or type(sys.platform) is not str:
        raise OSError("peer credentials need an AF_UNIX socket")
    if sys.platform.startswith("linux"):
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
        if type(raw) is not bytes or len(raw) != _UCRED.size:
            raise OSError("invalid SO_PEERCRED layout")
        pid, uid, gid = _UCRED.unpack(raw)
        return checked_cred(PeerCred(pid, uid, gid))
    if sys.platform == "darwin":
        raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED_SIZE)
        if type(raw) is not bytes or len(raw) > _XUCRED_SIZE:
            raise OSError("invalid LOCAL_PEERCRED layout")
        if len(raw) < _XUCRED_SIZE:
            raise OSError("xucred is shorter than the LOCAL_PEERCRED layout")
        version, uid = _XUCRED_PREFIX.unpack_from(raw)
        if version != XUCRED_VERSION:
            raise OSError("xucred cr_version is not XUCRED_VERSION")
        if not 0 <= struct.unpack_from("=h", raw, 8)[0] <= 16:
            raise OSError("invalid xucred group count")
        return checked_cred(PeerCred(None, uid, None))
    raise OSError(f"no peer credential source on {sys.platform}")
