"""The smallest handler a control API can sit behind: ping and health here, the rest delegated.

This is transport plumbing only. Stop, start and the rest of the control API belong to the
layer above (#327); ``with_ping_health`` answers liveness and hands every other op on.
"""

from __future__ import annotations

import sys
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    Message = dict[str, Any]
else:
    Message = dict
    # Keep postponed hints resolvable when typing is imported after this module.
    Any = getattr(sys.modules.get("typing"), "Any", 'sys.modules["typing"].Any')

from recursion_core.control._lazy_record import lazy_dataclass, lazy_field
from .errors import FrameError, PeerRefused
from .peercred import PeerCred, checked_cred

TRANSPORT_VERSION = 1


@lazy_dataclass()
class Connection:
    """Who is behind a frame: handed to the handler with every request on one connection.

    The transport authenticates the peer's uid and nothing more. Every same-uid process,
    including engine CLIs the daemon starts, passes that check, so the uid grants no scope:
    observe, control and approval belong to the layer above (D3 scopes, I-42), which can
    tell peers apart by ``peer`` (SO_PEERCRED pid/uid/gid at connect time), keep per-
    connection session state in ``state``, and key it by ``conn_id`` (unique per server).
    """

    conn_id: int
    peer: PeerCred
    state: dict[str, Any] = lazy_field(default_factory=dict)

    def __post_init__(self) -> None:
        if type(self.conn_id) is not int or self.conn_id < 0 or type(self.state) is not dict:
            raise ValueError("invalid connection context")
        try:
            checked_cred(self.peer)
        except OSError as exc:
            raise PeerRefused("peer credentials malformed") from exc
        if self.state:
            from copy import deepcopy
            self.state = deepcopy(self.state)
        else:
            self.state = {}


Handler = Callable[[Message, Connection], Message]


def _operation(message: Message):
    if type(message) is not dict or any(type(key) is not str for key in message):
        raise FrameError("frame_not_object")
    op = message.get("op")
    return op if type(op) is str else None


def unknown_op(message: Message, conn: Connection | None = None) -> Message:
    return {"ok": False, "error": {"code": "unknown_op", "op": _operation(message)}}


def with_ping_health(delegate: Handler = unknown_op) -> Handler:
    def handle(message: Message, conn: Connection) -> Message:
        op = _operation(message)
        if op == "ping":
            return {"ok": True, "op": "pong"}
        if op == "health":
            transport = conn.state.get("transport")
            if type(transport) is not str:
                transport = "unix"
            return {"ok": True, "op": "health", "transport": transport, "version": TRANSPORT_VERSION}
        return delegate(message, conn)

    return handle
