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
_XUCRED_HEADER = struct.Struct(_XUCRED_PREFIX.format + "h")
_XUCRED_SIZE = 4 + 4 + 2 + 2 + 4 * 16
_SOL_LOCAL = 0
_LOCAL_PEERCRED = 0x001


@lazy_dataclass(frozen=True)
class PeerCred:
    pid: int | None
    uid: int
    gid: int | None


def get_peer_cred(sock: socket.socket) -> PeerCred:
    af_unix = getattr(socket, "AF_UNIX", None)
    if af_unix is None or sock.family != af_unix:
        raise OSError("peer credentials need an AF_UNIX socket")
    if sys.platform.startswith("linux"):
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
        if not isinstance(raw, (bytes, bytearray)):
            raise OSError("SO_PEERCRED did not return bytes")
        with memoryview(raw) as view:
            if len(view) != _UCRED.size:
                raise OSError("invalid SO_PEERCRED layout")
            pid, uid, gid = _UCRED.unpack(view)
        if pid <= 0 or uid == 0xFFFFFFFF or gid == 0xFFFFFFFF:
            raise OSError("invalid SO_PEERCRED identity")
        return PeerCred(pid=pid, uid=uid, gid=gid)
    if sys.platform == "darwin":
        raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED_SIZE)
        if not isinstance(raw, (bytes, bytearray)):
            raise OSError("LOCAL_PEERCRED did not return bytes")
        with memoryview(raw) as view:
            if len(view) < _XUCRED_SIZE:
                raise OSError("xucred is shorter than the LOCAL_PEERCRED layout")
            version, uid, groups = _XUCRED_HEADER.unpack_from(view)
        if version != XUCRED_VERSION:
            raise OSError("xucred cr_version is not XUCRED_VERSION")
        if uid == 0xFFFFFFFF or not 0 <= groups <= 16:
            raise OSError("invalid LOCAL_PEERCRED identity")
        return PeerCred(pid=None, uid=uid, gid=None)
    raise OSError(f"no peer credential source on {sys.platform}")
