"""Fail-closed NetBird/Rosenpass and relay-first Iroh session policy.

The caller supplies observations from the pinned engines. A successful
relay send is committed before evaluating the direct path's peer identity.
"""
from __future__ import annotations

import hmac
import math
import re
import shutil
import threading
from collections import deque
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from typing import Never

from . import E_MESH_PQ_DEGRADED, E_RELAY_FIRST_STALL, MeshError

NETBIRD_PINNED_VERSION = "0.84.1"
IROH_MIN_VERSION = (1, 7, 0)
REQUIRED_QUIC_GROUP = "X25519MLKEM768"
PSK_GRACE_SECONDS = 60.0
MAX_PSK_ROTATION_INTERVAL_S = 3600.0
_PEER_KEY = re.compile(r"[0-9a-f]{64}")


def _canonical_key(key) -> bool:
    return type(key) is str and _PEER_KEY.fullmatch(key) is not None


RELAY_FIRST_BUDGET_MS = 50.0


def probe_transport_engines(which=None) -> dict[str, bool]:
    """Probe on demand. An injected lookup supplies availability without running binaries."""
    lookup = _probe_binary if which is None else which
    return {name: bool(lookup(name)) for name in ("netbird", "rosenpass", "iroh")}


def _probe_binary(name: str) -> bool:
    import subprocess

    executable = shutil.which(name)
    if not executable or name == "rosenpass":
        return bool(executable)
    flag = "version" if name == "netbird" else "--version"
    try:
        result = subprocess.run(
            [executable, flag], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=2, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    version = result.stdout.decode("ascii", "replace").strip().removeprefix(name + " ")
    if name == "netbird":
        return version.removeprefix("v") == NETBIRD_PINNED_VERSION
    return _supported_iroh(version)


class PeerState(str, Enum):
    PROBING = "probing"
    PQ_HANDSHAKE_OK = "pq_handshake_ok"
    RELAY_UP = "relay_up"
    DIRECT_UP = "direct_up"
    RELAY_ONLY = "relay_only"
    DEGRADED_CLOSED = "degraded_closed"


_UP = (PeerState.RELAY_UP, PeerState.DIRECT_UP, PeerState.RELAY_ONLY)


@dataclass(frozen=True)
class RosenpassStatus:
    active: bool
    mode: str
    psk_age_s: float
    rotation_interval_s: float
    wireguard_pq: bool


@dataclass(frozen=True)
class QuicHandshake:
    iroh_version: str
    key_exchange_group: str
    peer_key_hex: str
    zero_rtt_requested: bool = False
    zero_rtt_attempted: bool = False


@dataclass(frozen=True)
class RelayPathOutcome:
    relay_first_byte_ms: float
    waited_for_hole_punch: bool
    direct_punch_ok: bool
    direct_peer_key_hex: str | None = None


def _supported_iroh(version: str) -> bool:
    if type(version) is not str:
        return False
    match = re.fullmatch(r"v?([0-9]{1,9})\.([0-9]{1,9})(?:\.([0-9]{1,9}))?(?:\+[a-zA-Z0-9.-]+)?", version)
    return bool(match and tuple(map(int, match.groups("0"))) >= IROH_MIN_VERSION)


def _finite(value: float) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


class PqTransportSession:
    """One peer, with a pinned key shared by the QUIC and direct paths."""

    def __init__(
        self, peer_id: str, expected_peer_key_hex: str,
        plane_b_sink: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        if not _canonical_key(expected_peer_key_hex):
            raise MeshError(E_MESH_PQ_DEGRADED, "invalid peer key")
        self.peer_id = peer_id
        self.expected_peer_key_hex = expected_peer_key_hex
        self._plane_b_sink = plane_b_sink
        self._lock = threading.Lock()
        self._pending: deque[dict[str, object]] = deque()
        self._notifier: object | None = None
        self.state = PeerState.PROBING
        self._sent_frames: list[bytes] = []
        self._plane_b_events: list[dict[str, object]] = []

    @property
    def _notifying(self) -> bool:
        return self._notifier is not None

    @property
    def sent_frames(self) -> list[bytes]:
        with self._lock:
            return list(self._sent_frames)

    @property
    def plane_b_events(self) -> list[dict[str, object]]:
        with self._lock:
            return [record.copy() for record in self._plane_b_events]

    # Publish one state so readers never see a partially updated tunnel or path.
    @property
    def tunnel_open(self) -> bool:
        return self.state in (PeerState.PQ_HANDSHAKE_OK, *_UP)

    @property
    def active_path(self) -> str | None:
        state = self.state
        if state is PeerState.DIRECT_UP:
            return "direct"
        return "relay" if state in (PeerState.RELAY_UP, PeerState.RELAY_ONLY) else None

    @contextmanager
    def _transition(self):
        failed = False
        try:
            with self._lock:
                yield
        except BaseException:
            failed = True
            raise
        finally:
            if self._plane_b_sink is not None:
                self._drain_plane_b(suppress_exc=failed)

    def _drain_plane_b(self, *, suppress_exc: bool = False) -> None:
        # One caller delivers in commit order. A sink may itself trigger a transition.
        token, first_err = object(), None
        try:
            with self._lock:
                if self._notifier is not None or not self._pending: return
                self._notifier = token
            while True:
                with self._lock:
                    if not self._pending:
                        self._notifier = None
                        break
                    record = self._pending.popleft()
                try:
                    self._plane_b_sink(record)
                except BaseException as exc:
                    if (first_err is None
                            or (isinstance(first_err, Exception) and not isinstance(exc, Exception))
                            or (isinstance(exc, (KeyboardInterrupt, SystemExit))
                                and not isinstance(first_err, (KeyboardInterrupt, SystemExit)))):
                        first_err = exc
                finally:
                    record = None
        except BaseException:
            if not suppress_exc: raise
        finally:
            if self._notifier is token:
                with self._lock:
                    if self._notifier is token: self._notifier = None
        if first_err is not None and not suppress_exc:
            raise first_err

    def _emit_plane_b(self, event: str, code: str, ok: bool, detail: str) -> None:
        record = {"event": event, "peer_id": self.peer_id, "state": self.state.value,
                  "code": code, "ok": ok, "detail": detail}
        self._plane_b_events.append(record)
        if self._plane_b_sink is not None:
            self._pending.append(record.copy())

    def _close_locked(self, detail: str) -> Never:
        self.state = PeerState.DEGRADED_CLOSED
        self._emit_plane_b("pq_degraded", E_MESH_PQ_DEGRADED, False, detail)
        raise MeshError(E_MESH_PQ_DEGRADED, detail)

    def check_rosenpass_watchdog(self, status: RosenpassStatus) -> None:
        with self._transition():
            self._check_rosenpass(status)

    def _check_rosenpass(self, status: RosenpassStatus | None) -> None:
        if not isinstance(status, RosenpassStatus) or status.active is not True:
            self._close_locked("Rosenpass inactive")
        if type(status.mode) is not str or status.mode != "strict":
            self._close_locked("strict Rosenpass required")
        if status.wireguard_pq is not True:
            self._close_locked("WireGuard peer lacks PQ protection")
        age, interval = status.psk_age_s, status.rotation_interval_s
        if not _finite(age) or not _finite(interval) or not 0 < interval <= MAX_PSK_ROTATION_INTERVAL_S or age < 0:
            self._close_locked("invalid PSK rotation timing")
        if age > interval + PSK_GRACE_SECONDS:
            self._close_locked("PSK rotation overdue")

    def complete_pq_handshake(self, status: RosenpassStatus, quic: QuicHandshake) -> None:
        with self._transition():
            if self.state is PeerState.DEGRADED_CLOSED:
                self._close_locked("session closed")
            self._check_rosenpass(status)
            if not isinstance(quic, QuicHandshake) or not _supported_iroh(quic.iroh_version):
                self._close_locked("unsupported Iroh version")
            if type(quic.key_exchange_group) is not str or quic.key_exchange_group != REQUIRED_QUIC_GROUP:
                self._close_locked("hybrid QUIC group required")
            if quic.zero_rtt_requested is not False or quic.zero_rtt_attempted is not False:
                self._close_locked("QUIC early data refused")
            if not _canonical_key(quic.peer_key_hex) or not hmac.compare_digest(
                    quic.peer_key_hex, self.expected_peer_key_hex):
                self._close_locked("QUIC peer key mismatch")
            self.state = PeerState.PQ_HANDSHAKE_OK
            self._emit_plane_b("pq_handshake_ok", "", True, REQUIRED_QUIC_GROUP)

    def send_relay_first(
        self, payload: bytes, path: RelayPathOutcome, *,
        watchdog: RosenpassStatus | None = None, zero_rtt: bool = False,
    ) -> PeerState:
        with self._transition():
            if zero_rtt is not False:
                self._close_locked("QUIC early data refused")
            if not self.tunnel_open:
                self._close_locked("PQ handshake required")
            self._check_rosenpass(watchdog)
            if not isinstance(path, RelayPathOutcome) or type(payload) is not bytes:
                self._close_locked("invalid relay path or frame")
            elapsed = path.relay_first_byte_ms
            if (path.waited_for_hole_punch is not False or not _finite(elapsed)
                    or not 0 <= elapsed < RELAY_FIRST_BUDGET_MS):
                detail = "first byte must use the relay within budget without waiting for a punch"
                self._emit_plane_b("relay_first_stall", E_RELAY_FIRST_STALL, False, detail)
                raise MeshError(E_RELAY_FIRST_STALL, detail)

            self.state = PeerState.RELAY_UP
            self._sent_frames.append(payload)
            self._emit_plane_b("relay_up", "", True, "first frame sent")
            key = path.direct_peer_key_hex
            if key is not None and not _canonical_key(key):
                self._close_locked("invalid direct peer key")
            if path.direct_punch_ok is True:
                if key is None or not hmac.compare_digest(key, self.expected_peer_key_hex):
                    self._close_locked("direct peer key mismatch")
                self.state = PeerState.DIRECT_UP
                self._emit_plane_b("direct_up", "", True, "direct peer verified")
            else:
                self.state = PeerState.RELAY_ONLY
                self._emit_plane_b("relay_only", "", True, "direct path unavailable")
            return self.state

    def send_data(self, payload: bytes, *, watchdog: RosenpassStatus, zero_rtt: bool = False) -> None:
        with self._transition():
            if zero_rtt is not False:
                self._close_locked("QUIC early data refused")
            self._check_rosenpass(watchdog)
            if type(payload) is not bytes:
                self._close_locked("invalid frame")
            if self.state not in _UP:
                self._close_locked("no authenticated path")
            self._sent_frames.append(payload)
