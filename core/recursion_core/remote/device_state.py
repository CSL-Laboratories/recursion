"""A paired device's lifecycle as a model (lane REMOTE, first slice): admitted, expired, revoked.

In memory and pure: no token, no file, and no daemon reads it. It fixes the rules the device store and
the phone door of this lane's later slices keep, so that they are tested before either exists:

* A device holds the scopes its pairing granted and never manage. Asking for manage is ``scope_refused``,
  and so is asking for any scope it was not granted.
* A device at or past its expiry, the 30-day cap, or 7 days without an accepted call is refused
  ``device_expired``; a revoked one ``device_revoked``, at once, on its very next request. Revocation
  is final: the same device id is never admitted again.
* ``revoke`` names every live connection the device holds, so the door closes each one, and keeps each
  as the revoked device's. Until the door's ``disconnect`` of it, a request on such a connection is
  refused ``device_revoked`` (``check_connection``), and no device is admitted on its id: ``connect``
  answers ``connection_exists``, so a connection the door still holds is never counted as another
  device's. Every other request is checked against the device's state at that moment, never against an
  earlier answer.
* After that ``disconnect`` the book keeps the record for ``revoked_connection_keep_s`` seconds on its
  clock, and the same holds while it is kept. ``None`` (the first value, ``REVOKED_CONNECTION_KEEP_S``)
  never forgets: that id is never admitted again in the book's life. ``0`` drops it at the disconnect,
  and the id is then admitted as any new one.
* ``connect`` and ``revoke`` are decided under one lock: a connection is either refused or named by the
  revocation, never admitted and missed.
* A record the book hands out is a frozen snapshot: changing it is refused, and the book's own state
  changes only under its lock (a revocation replaces the record).
* A wrong argument (no grant, a device id that is not 1 to 64 letters, digits, ``_`` or ``-``, a subclass of
  ``str`` included, a scope that only equals one the device holds,
  an expiry that is not a finite number, a connection id that is not exactly a ``str`` or an ``int``) is a
  typed refusal, never a ``TypeError`` or an ``OverflowError`` (an int no float holds is not a finite number).
* A clock that gives no finite time never loosens anything: no device is added and no release is timed
  (``bad_clock``), a device is taken as expired, a revoked device's connection stays held, and a revocation
  still takes effect, also when the clock raises. A time before the pairing is of a clock that started again:
  the device is expired on it (``pairing.pairing_lapsed``).
* The book is bounded: at most ``MAX_DEVICES`` devices, the revoked ones counted since their ids are never used
  again, and at most ``MAX_DEVICE_CONNECTIONS`` live connections of one device, so that no device fills the
  book for another. Past either the answer is ``pairing_busy`` and the book stays as it was.

How long a device stays paired is capped by the settled values in ``pairing.py`` (record
20261115-csl238-harness-dr-09-phone-pairing-01): at most 30 days from pairing, and 7 days from
pairing or from the last accepted call, whichever bound comes first. The caller may name an
earlier expiry. A later one is brought back to the 30-day cap. An accepted call is an admission
that is allowed (``admit``, ``connect`` or ``check_connection``). A refused call does not move
the unused bound.
"""

from __future__ import annotations

import dataclasses
import heapq
import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from recursion_core.remote.pairing import (MANAGE, PAIRING_MAX_AGE_S, PairingGrant, PairingRefused, device_label,
                                           device_scopes, finite_number, is_device_id, pairing_lapsed, read_clock,
                                           time_or_none)
from recursion_core.remote.rights import shown_word


# How long the book keeps the record of a revoked device's connection after the door's disconnect of it,
# in seconds on the book's clock: None never forgets (the id is never admitted again in the book's life),
# 0 drops it at the disconnect. Before the disconnect it is always kept. The one place the first value is
# named: it becomes the row remote.device.revoked_connection_keep_s of the person's settings file when that
# file is in this tree, an argument of DeviceBook still winning.
REVOKED_CONNECTION_KEEP_S: float | None = None
# The most the book holds. A device's connections are bounded on their own, so one device never uses up another's.
MAX_DEVICES = 4096
MAX_DEVICE_CONNECTIONS = 4096
ConnectionId = str | int  # what the door names a live connection by; the exact types only (_key)


@dataclass(frozen=True)
class Admission:
    """One decision. It is not a capability: the next request is decided again."""

    ok: bool
    code: str | None = None
    detail: str = ""


ADMITTED = Admission(True)
# The detail of connection_exists for an id a revoked device's connection still holds.
REVOKED_CONNECTION_HELD = "the id is held by a revoked device's connection: give the new connection a new id"


@dataclass(frozen=True)
class DeviceRecord:
    device_id: str
    label: str
    scopes: tuple[str, ...]
    paired_at: float
    expires_at: float
    revoked_at: float | None = None
    last_accepted_at: float | None = None

    def public(self, now: float | None) -> dict:
        """What a list shows: no secret is held here, and none is shown."""
        if self.revoked_at is not None:
            state = "revoked"
        elif (not finite_number(now) or now >= self.expires_at
                or pairing_lapsed(self.paired_at, self.last_accepted_at, now)):
            state = "expired"
        else:
            state = "active"
        return {"device_id": self.device_id, "label": self.label, "scopes": list(self.scopes),
                "paired_at": self.paired_at, "expires_at": self.expires_at, "state": state}


@dataclass(frozen=True)
class _RevokedConnection:
    """A connection ``revoke`` named: whose it was, and when the door's disconnect came (``None``: not yet)."""

    device_id: str
    released_at: float | None = None


def _key(conn_id: object) -> bool:
    """An exact ``str`` or ``int``: ``True`` and ``1.0`` equal ``1`` as dict keys, so neither names a connection."""
    return type(conn_id) is str or type(conn_id) is int


def _owned_by(owner: str | None, expected: object | None) -> bool:
    """Whether ``owner`` is the device the caller expects (``None``: no one named). Only an exact ``str`` names
    one: another object's own ``__eq__`` would answer for it."""
    return expected is None or (type(expected) is str and owner == expected)


@dataclass
class DeviceBook:
    """Paired devices and their live connections, in memory, under one lock. ``clock`` is monotonic.

    ``revoked_connection_keep_s``: how long the record of a revoked device's connection is kept after the
    door's disconnect of it (``None``: never forgotten; ``0``: dropped at the disconnect).
    """

    clock: Callable[[], float] = time.monotonic
    revoked_connection_keep_s: float | None = REVOKED_CONNECTION_KEEP_S
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _devices: dict[str, DeviceRecord] = field(default_factory=dict, init=False, repr=False)
    _connections: dict[ConnectionId, str] = field(default_factory=dict, init=False, repr=False)
    _revoked: dict[ConnectionId, _RevokedConnection] = field(default_factory=dict, init=False, repr=False)
    _revoked_heap: list[tuple[float, int, ConnectionId]] = field(default_factory=list, init=False, repr=False)
    _revoked_seq: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        keep = self.revoked_connection_keep_s
        # The float infinity is taken (it never forgets, as None); any other value must be finite as a float.
        # The type is checked before the value: Decimal("Infinity") equals math.inf, and comparing
        # Decimal("sNaN") raises decimal.InvalidOperation.
        never = keep is None or (type(keep) is float and keep == math.inf)
        if not never and (not finite_number(keep) or keep < 0):
            raise PairingRefused("setting_invalid", "revoked_connection_keep_s is None (never forget) or a "
                                 "number of seconds, 0 or more")

    def add(self, grant: PairingGrant, *, expires_at: float) -> DeviceRecord:
        """Record a redeemed offer as a device and return its frozen record. A known id (revoked too) is refused."""
        # Exactly a PairingGrant: a subclass could give one device id to the check and another to the book.
        if type(grant) is not PairingGrant:
            raise PairingRefused("grant_invalid", "a device is added from a PairingGrant")
        device_id = grant.device_id
        if not is_device_id(device_id):
            raise PairingRefused("grant_invalid", "a device id is 1 to 64 letters, digits, '_' or '-'")
        if not finite_number(expires_at):
            raise PairingRefused("expiry_invalid", "a device's expiry is a finite number on the book's clock")
        scopes = device_scopes(grant.scopes)
        label = device_label(grant.label)
        with self._lock:
            now = read_clock(self.clock)
            if device_id in self._devices:
                raise PairingRefused("device_exists", "a device id is never reused")
            if not expires_at > now:
                raise PairingRefused("expiry_invalid", "a device's expiry must be in the future")
            if len(self._devices) >= MAX_DEVICES:
                raise PairingRefused("pairing_busy", "device book full")
            # A caller may ask for longer. The pairing still lasts at most the settled cap.
            capped = min(expires_at, now + PAIRING_MAX_AGE_S)
            if capped <= now:
                raise PairingRefused("expiry_invalid", "the capped expiry must be in the future")
            record = DeviceRecord(device_id, label, scopes, now, capped)
            self._devices[device_id] = record
            return dataclasses.replace(record)

    def admit(self, device_id: object, scope: str) -> Admission:
        with self._lock:
            return self._accepted(device_id, scope)

    def peek(self, device_id: object, scope: str) -> Admission:
        """Check admission without renewing inactivity time."""
        with self._lock:
            decision, _, _ = self._admit(device_id, scope)
            return decision

    def connection_owner(self, conn_id: ConnectionId) -> str | None:
        """Return the active device id owning ``conn_id``, or ``None`` if unknown or revoked."""
        if not _key(conn_id):
            return None
        with self._lock:
            if self._held(conn_id):
                return None
            return self._connections.get(conn_id)

    def has_live_connections(self, device_id: object) -> bool:
        """Whether ``device_id`` currently holds at least one tracked live connection."""
        if type(device_id) is not str:
            return False
        with self._lock:
            return any(owner == device_id for owner in self._connections.values())

    def has_any_live_connections(self) -> bool:
        """Whether any paired device currently holds a tracked live connection."""
        with self._lock:
            return bool(self._connections)

    def connect(self, device_id: object, conn_id: ConnectionId, *, scope: str = "read") -> Admission:
        """Admit a new live connection for ``scope`` and remember it, so that a revocation can name it."""
        if not _key(conn_id):
            return Admission(False, "connection_invalid")
        with self._lock:
            decision, record, now = self._admit(device_id, scope)
            if now is not None and self._revoked_heap:
                self._sweep_revoked(now)
            if decision.ok and record is not None and now is not None:
                if conn_id in self._connections:
                    return Admission(False, "connection_exists")
                if self._held(conn_id):
                    return Admission(False, "connection_exists", REVOKED_CONNECTION_HELD)
                if (len(self._connections) >= MAX_DEVICE_CONNECTIONS
                        and sum(owner == device_id for owner in self._connections.values()) >= MAX_DEVICE_CONNECTIONS):
                    return Admission(False, "pairing_busy", "the device holds too many live connections")
                self._connections[conn_id] = device_id  # type: ignore[assignment]
                self._note(record, now)
            return decision

    def check_connection(self, conn_id: ConnectionId, scope: str, *,
                         expected_device_id: object | None = None) -> Admission:
        """A request on a live connection, decided against the device as it is now."""
        if not _key(conn_id):
            return Admission(False, "connection_invalid")
        with self._lock:
            if self._held(conn_id):
                return Admission(False, "device_revoked")
            device_id = self._connections.get(conn_id)
            if device_id is None:
                return Admission(False, "connection_unknown")
            if not _owned_by(device_id, expected_device_id):
                return Admission(False, "connection_mismatch")
            return self._accepted(device_id, scope)

    def disconnect(self, conn_id: ConnectionId, *, expected_device_id: object | None = None) -> None:
        """The door closed ``conn_id``. A connection a revocation named is then kept as the setting says."""
        if not _key(conn_id):
            return
        with self._lock:
            if _owned_by(self._connections.get(conn_id), expected_device_id):
                self._connections.pop(conn_id, None)
            revoked = self._revoked.get(conn_id)
            if (revoked is not None and revoked.released_at is None
                    and _owned_by(revoked.device_id, expected_device_id)):
                keep = self.revoked_connection_keep_s
                if keep == 0:
                    del self._revoked[conn_id]
                else:
                    now = read_clock(self.clock)  # refused: the record stays held, for a later disconnect
                    self._revoked[conn_id] = dataclasses.replace(revoked, released_at=now)
                    if keep is not None and math.isfinite(keep):
                        self._revoked_seq += 1
                        heapq.heappush(self._revoked_heap, (now + keep, self._revoked_seq, conn_id))
                        self._sweep_revoked(now)

    def revoke(self, device_id: str) -> tuple[ConnectionId, ...]:
        """Revoke a device for good and return its live connections, which the caller must close."""
        with self._lock:
            record = self._devices.get(device_id) if type(device_id) is str else None
            if record is None:
                raise PairingRefused("device_unknown")
            now = time_or_none(self.clock) if record.revoked_at is None else None
            if record.revoked_at is None:
                revoked_at = now
                if now is None:
                    # A broken clock never stops a revocation: it is dated at the last time known of the device.
                    revoked_at = record.paired_at if record.last_accepted_at is None else record.last_accepted_at
                self._devices[device_id] = dataclasses.replace(record, revoked_at=revoked_at)
            closing = tuple(conn for conn, owner in self._connections.items() if owner == device_id)
            for conn in closing:
                del self._connections[conn]
                self._revoked[conn] = _RevokedConnection(device_id)
            if now is not None:
                self._sweep_revoked(now)
            return closing

    def _sweep_revoked(self, now: float) -> None:
        keep = self.revoked_connection_keep_s
        if keep is None or not math.isfinite(keep):
            return
        while self._revoked_heap and self._revoked_heap[0][0] <= now:
            _, _, cid = self._revoked_heap[0]
            rec = self._revoked.get(cid)
            if rec is not None and rec.released_at is not None:
                if now <= rec.released_at:  # positive keep rounded down to the release instant
                    break
                del self._revoked[cid]
            heapq.heappop(self._revoked_heap)

    def list(self) -> list[dict]:
        with self._lock:
            now = time_or_none(self.clock)
            return [record.public(now) for record in self._devices.values()]

    def _held(self, conn_id: ConnectionId) -> bool:
        """Called with the lock held: whether ``conn_id`` is a revoked device's connection the book still keeps.
        The clock is read only for a record whose disconnect came and whose keeping ends."""
        revoked = self._revoked.get(conn_id)
        if revoked is None:
            return False
        keep = self.revoked_connection_keep_s
        if revoked.released_at is None or keep is None:
            return True
        now = time_or_none(self.clock)
        if now is None or now <= revoked.released_at or now < revoked.released_at + keep:
            return True
        del self._revoked[conn_id]
        self._sweep_revoked(now)
        return False

    def _accepted(self, device_id: object, scope: str) -> Admission:
        """Admit, and when the call is allowed remember it as the last accepted call."""
        decision, record, now = self._admit(device_id, scope)
        if now is not None and self._revoked_heap:
            self._sweep_revoked(now)
        if decision.ok and record is not None and now is not None:
            self._note(record, now)
        return decision

    def _note(self, record: DeviceRecord, now: float) -> None:
        if record.last_accepted_at != now:
            self._devices[record.device_id] = dataclasses.replace(record, last_accepted_at=now)

    def _admit(self, device_id: object, scope: str) -> tuple[Admission, DeviceRecord | None, float | None]:
        """Called with the lock held. The clock is read after the revocation check, inside the window a
        racing revocation would use, so that a test can stand in that window (tests/test_device_state.py)."""
        record = self._devices.get(device_id) if type(device_id) is str else None
        if record is None:
            return Admission(False, "device_unknown"), None, None
        if record.revoked_at is not None:
            return Admission(False, "device_revoked"), None, None
        now = time_or_none(self.clock)
        if (now is None or now >= record.expires_at
                or pairing_lapsed(record.paired_at, record.last_accepted_at, now)):
            return Admission(False, "device_expired"), None, None
        if type(scope) is not str:  # a subclass could equal a scope it does not spell
            return Admission(False, "scope_refused", f"unknown scope {shown_word(scope)}"), None, None
        if scope == MANAGE:
            return Admission(False, "scope_refused", "pairing never grants manage"), None, None
        if scope not in record.scopes:
            return Admission(False, "scope_refused", f"the device was not granted {shown_word(scope)}"), None, None
        return dataclasses.replace(ADMITTED), record, now
