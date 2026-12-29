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
* A wrong argument (no grant, a device id that is not a non-empty ``str``, a subclass of ``str`` included,
  an expiry that is not a finite number, a connection id that cannot be a key) is a typed refusal, never a
  ``TypeError``.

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
from collections.abc import Callable, Hashable
from dataclasses import dataclass, field

from .pairing import (MANAGE, PAIRING_MAX_AGE_S, PairingGrant, PairingRefused, device_label, device_scopes,
                      pairing_lapsed)


# How long the book keeps the record of a revoked device's connection after the door's disconnect of it,
# in seconds on the book's clock: None never forgets (the id is never admitted again in the book's life),
# 0 drops it at the disconnect. Before the disconnect it is always kept. The one place the first value is
# named: it becomes the row remote.device.revoked_connection_keep_s of the person's settings file when that
# file is in this tree, an argument of DeviceBook still winning.
REVOKED_CONNECTION_KEEP_S: float | None = None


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

    def public(self, now: float) -> dict:
        """What a list shows: no secret is held here, and none is shown."""
        if self.revoked_at is not None:
            state = "revoked"
        else:
            now_f = _to_finite_float(now)
            if (now_f is None or now_f >= self.expires_at
                    or pairing_lapsed(self.paired_at, self.last_accepted_at, now_f)):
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
    _conn_ref: object = field(default=None, repr=False, compare=False)


_ID_TAG = object()
_MAX_KEY_DEPTH = 8
_MAX_KEY_NODES = 64
_TYPE_MRO = type.__dict__["__mro__"]
_TYPE_DICT = type.__dict__["__dict__"]


def _is_subtype(cls: type, base: type) -> bool:
    for entry in _TYPE_MRO.__get__(cls, type):
        if entry is base:
            return True
    return False


def _to_finite_float(value: object) -> float | None:
    t = type(value)
    if t is bool or _is_subtype(t, bool) or not (t is int or t is float or _is_subtype(t, int) or _is_subtype(t, float)):
        return None
    try:
        num = float(value)  # type: ignore[arg-type]
    except (OverflowError, TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _retention_deadline(released_at: float, keep: float) -> float | None:
    """Earliest finite float ``until`` with ``until - released_at >= keep`` (or ``None`` to retain indefinitely)."""
    if keep == 0:
        return released_at
    until = released_at + keep
    if not math.isfinite(until):
        return None
    if until - released_at < keep:
        until = math.nextafter(until, math.inf)
    if not math.isfinite(until) or not (until > released_at):
        return None
    return until


def _uses_builtin_ops(cls: type, base: type) -> bool:
    """True iff every class in ``cls``'s C MRO up to ``base`` leaves ``__hash__`` and ``__eq__`` untouched."""
    for entry in _TYPE_MRO.__get__(cls, type):
        if entry is base:
            return True
        ns = _TYPE_DICT.__get__(entry, type)
        if "__hash__" in ns or "__eq__" in ns:
            return False
    return False


def _norm_container(value: object, depth: int, budget: list[int]) -> tuple[bool, Hashable, bool]:
    if depth > _MAX_KEY_DEPTH or budget[0] <= 0:
        return False, None, False
    budget[0] -= 1
    t = type(value)
    if t is str or t is bytes or t is int or t is bool:
        return True, value, False  # type: ignore[return-value]
    if t is float:
        return (True, value, False) if math.isfinite(value) else (False, None, False)
    if t is object:
        return (False, None, False) if value is _ID_TAG else (True, value, False)
    if t is tuple or _uses_builtin_ops(t, tuple):
        if tuple.__len__(value) > budget[0]:  # type: ignore[arg-type]
            return False, None, False
        items: list[Hashable] = []
        has_id = False
        for elem in tuple.__iter__(value):  # type: ignore[arg-type]
            ok, norm, elem_id = _norm_container(elem, depth + 1, budget)
            if not ok:
                return False, None, False
            items.append(norm)
            has_id = has_id or elem_id
        return True, tuple(items), has_id
    if t is frozenset:
        if frozenset.__len__(value) > budget[0]:
            return False, None, False
        items = []
        has_id = False
        for elem in frozenset.__iter__(value):
            ok, norm, elem_id = _norm_container(elem, depth + 1, budget)
            if not ok:
                return False, None, False
            items.append(norm)
            has_id = has_id or elem_id
        return True, frozenset(items), has_id
    if _uses_builtin_ops(t, object):
        return True, (_ID_TAG, id(value)), True
    return False, None, False


def _normalize_key(conn_id: object) -> tuple[bool, Hashable, bool]:
    """Validate ``conn_id`` and return ``(ok, immutable_builtin_key, uses_identity_tag)``.

    Admits only keys that are provably C-level non-raising and hash-stable: builtin immutables
    (``str``, ``bytes``, ``int``, ``bool``, finite ``float``, ``object``, bounded ``tuple`` /
    ``frozenset`` / ``NamedTuple`` thereof) and identity-keyed objects (mapped to an internal
    ``(_ID_TAG, id(obj))`` key while keeping a strong reference to ``obj`` for the entry's life).
    """
    t = type(conn_id)
    if t is str or t is bytes or t is int or t is bool:
        return True, conn_id, False  # type: ignore[return-value]
    if t is float:
        return (True, conn_id, False) if math.isfinite(conn_id) else (False, None, False)
    if t is object:
        return (False, None, False) if conn_id is _ID_TAG else (True, conn_id, False)
    if t is tuple or t is frozenset or _uses_builtin_ops(t, tuple):
        return _norm_container(conn_id, 0, [_MAX_KEY_NODES])
    if _uses_builtin_ops(t, object):
        return True, (_ID_TAG, id(conn_id)), True
    return False, None, False


def _key(conn_id: object) -> bool:
    return _normalize_key(conn_id)[0]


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
    _connections: dict[Hashable, str] = field(default_factory=dict, init=False, repr=False)
    _by_device: dict[str, dict[Hashable, tuple[Hashable, bool]]] = field(default_factory=dict, init=False, repr=False)
    _revoked: dict[Hashable, _RevokedConnection] = field(default_factory=dict, init=False, repr=False)
    _revoked_heap: list[tuple[float, int, Hashable]] = field(default_factory=list, init=False, repr=False)
    _revoked_seq: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        keep = self.revoked_connection_keep_s
        if keep is not None:
            t = type(keep)
            if t is bool or _is_subtype(t, bool) or not (t is int or t is float or _is_subtype(t, int) or _is_subtype(t, float)):
                raise PairingRefused("setting_invalid", "revoked_connection_keep_s is None (never forget) or a "
                                     "number of seconds, 0 or more")
            try:
                keep_f = float(keep)
            except (OverflowError, TypeError, ValueError):
                raise PairingRefused("setting_invalid", "revoked_connection_keep_s is None (never forget) or a "
                                     "number of seconds, 0 or more") from None
            if math.isnan(keep_f) or keep_f < 0:
                raise PairingRefused("setting_invalid", "revoked_connection_keep_s is None (never forget) or a "
                                     "number of seconds, 0 or more")
            self.revoked_connection_keep_s = keep_f

    def _finite_now(self) -> float | None:
        return _to_finite_float(self.clock())

    def _now(self) -> float:
        now = self._finite_now()
        if now is None:
            raise PairingRefused("clock_invalid", "the book's clock must return a finite number")
        return now

    def _drop_from_device(self, device_id: str, norm_key: Hashable) -> None:
        bucket = self._by_device.get(device_id)
        if bucket is None:
            return
        bucket.pop(norm_key, None)
        if not bucket:
            self._by_device.pop(device_id, None)

    def add(self, grant: PairingGrant, *, expires_at: float) -> DeviceRecord:
        """Record a redeemed offer as a device and return its frozen record. A known id (revoked too) is refused."""
        if not _is_subtype(type(grant), PairingGrant):
            raise PairingRefused("grant_invalid", "a device is added from a PairingGrant")
        if type(grant.device_id) is not str or not grant.device_id:
            raise PairingRefused("grant_invalid", "a device id is a non-empty string")
        expires_f = _to_finite_float(expires_at)
        if expires_f is None:
            raise PairingRefused("expiry_invalid", "a device's expiry is a finite number on the book's clock")
        scopes = device_scopes(grant.scopes)
        label = device_label(grant.label)
        with self._lock:
            now = self._now()
            if grant.device_id in self._devices:
                raise PairingRefused("device_exists", "a device id is never reused")
            if not expires_f > now:
                raise PairingRefused("expiry_invalid", "a device's expiry must be in the future")
            # A caller may ask for longer. The pairing still lasts at most the settled cap.
            cap_end = now + PAIRING_MAX_AGE_S
            capped = min(expires_f, cap_end)
            if (not math.isfinite(cap_end) or not math.isfinite(capped)
                    or not (capped > now) or pairing_lapsed(now, None, now)):
                raise PairingRefused("clock_invalid", "the book's clock precision cannot represent the pairing window")
            record = DeviceRecord(grant.device_id, label, scopes, now, capped)
            self._devices[grant.device_id] = record
            return record

    def admit(self, device_id: object, scope: str) -> Admission:
        with self._lock:
            return self._accepted(device_id, scope)

    def peek(self, device_id: object, scope: str) -> Admission:
        """Check admission without renewing inactivity time."""
        with self._lock:
            decision, _, _ = self._admit(device_id, scope)
            return decision

    def connection_owner(self, conn_id: Hashable) -> str | None:
        """Return the active device id owning ``conn_id``, or ``None`` if unknown or revoked."""
        ok, norm_key, _ = _normalize_key(conn_id)
        if not ok:
            return None
        with self._lock:
            if self._held(norm_key):
                return None
            return self._connections.get(norm_key)

    def has_live_connections(self, device_id: object) -> bool:
        """Whether ``device_id`` currently holds at least one tracked live connection."""
        if type(device_id) is not str:
            return False
        with self._lock:
            return bool(self._by_device.get(device_id))

    def has_any_live_connections(self) -> bool:
        """Whether any paired device currently holds a tracked live connection."""
        with self._lock:
            return bool(self._connections)

    def connect(self, device_id: object, conn_id: Hashable, *, scope: str = "read") -> Admission:
        """Admit a new live connection for ``scope`` and remember it, so that a revocation can name it."""
        ok, norm_key, has_id = _normalize_key(conn_id)
        if not ok:
            return Admission(False, "connection_invalid")
        with self._lock:
            decision, record, now = self._admit(device_id, scope)
            if now is not None and self._revoked_heap:
                self._sweep_revoked(now)
            if decision.ok and record is not None and now is not None:
                if norm_key in self._connections:
                    return Admission(False, "connection_exists")
                if self._held(norm_key):
                    return Admission(False, "connection_exists", REVOKED_CONNECTION_HELD)
                owner = record.device_id
                self._connections[norm_key] = owner
                bucket = self._by_device.get(owner)
                if bucket is None:
                    self._by_device[owner] = {norm_key: (conn_id, has_id)}
                else:
                    bucket[norm_key] = (conn_id, has_id)
                self._note(record, now)
            return decision

    def check_connection(self, conn_id: Hashable, scope: str, *,
                         expected_device_id: object | None = None) -> Admission:
        """A request on a live connection, decided against the device as it is now."""
        ok, norm_key, _ = _normalize_key(conn_id)
        if not ok:
            return Admission(False, "connection_invalid")
        with self._lock:
            if self._held(norm_key):
                return Admission(False, "device_revoked")
            device_id = self._connections.get(norm_key)
            if device_id is None:
                return Admission(False, "connection_unknown")
            if expected_device_id is not None and (type(expected_device_id) is not str
                                                   or device_id != expected_device_id):
                return Admission(False, "connection_mismatch")
            return self._accepted(device_id, scope)

    def disconnect(self, conn_id: Hashable, *, expected_device_id: object | None = None) -> None:
        """The door closed ``conn_id``. A connection a revocation named is then kept as the setting says."""
        if expected_device_id is not None and type(expected_device_id) is not str:
            return
        ok, norm_key, _ = _normalize_key(conn_id)
        with self._lock:
            if not ok:
                id_key = (_ID_TAG, id(conn_id))
                live_owner = self._connections.get(id_key)
                live_entry = None if live_owner is None else self._by_device.get(live_owner, {}).get(id_key)
                rev_entry = self._revoked.get(id_key)
                if not ((live_entry is not None and live_entry[0] is conn_id)
                        or (rev_entry is not None and rev_entry._conn_ref is conn_id)):
                    return
                norm_key = id_key
            owner = self._connections.get(norm_key)
            if owner is not None and (expected_device_id is None or owner == expected_device_id):
                self._connections.pop(norm_key, None)
                self._drop_from_device(owner, norm_key)
            revoked = self._revoked.get(norm_key)
            if (revoked is not None and revoked.released_at is None
                    and (expected_device_id is None or revoked.device_id == expected_device_id)):
                keep = self.revoked_connection_keep_s
                if keep == 0:
                    self._revoked.pop(norm_key, None)
                else:
                    now = self._now()
                    self._revoked[norm_key] = dataclasses.replace(revoked, released_at=now)
                    if keep is not None and math.isfinite(keep):
                        deadline = _retention_deadline(now, keep)
                        if deadline is not None:
                            self._revoked_seq += 1
                            heapq.heappush(self._revoked_heap, (deadline, self._revoked_seq, norm_key))
                        self._sweep_revoked(now)

    def revoke(self, device_id: str) -> tuple[Hashable, ...]:
        """Revoke a device for good and return its live connections, which the caller must close."""
        with self._lock:
            record = self._devices.get(device_id) if type(device_id) is str else None
            if record is None:
                raise PairingRefused("device_unknown")
            now = self._now() if record.revoked_at is None else None
            if record.revoked_at is None:
                self._devices[device_id] = dataclasses.replace(record, revoked_at=now)
            entries = self._by_device.pop(device_id, None)
            if entries:
                shared_revoked = _RevokedConnection(device_id)
                closing: list[Hashable] = []
                for norm_key, (orig_conn, has_id) in entries.items():
                    self._connections.pop(norm_key, None)
                    self._revoked[norm_key] = (_RevokedConnection(device_id, _conn_ref=orig_conn)
                                               if has_id else shared_revoked)
                    closing.append(orig_conn)
                result = tuple(closing)
            else:
                result = ()
            if now is not None and self._revoked_heap:
                self._sweep_revoked(now)
            return result

    def _sweep_revoked(self, now: float) -> None:
        keep = self.revoked_connection_keep_s
        if keep is None or not math.isfinite(keep) or _to_finite_float(now) is None:
            return
        while self._revoked_heap and self._revoked_heap[0][0] <= now:
            _, _, norm_key = heapq.heappop(self._revoked_heap)
            rec = self._revoked.get(norm_key)
            if rec is not None and rec.released_at is not None:
                until = _retention_deadline(rec.released_at, keep)
                if until is not None and now >= until and (now - rec.released_at) >= keep:
                    del self._revoked[norm_key]

    def list(self) -> list[dict]:
        with self._lock:
            now = self._now()
            return [record.public(now) for record in self._devices.values()]

    def _held(self, norm_key: Hashable) -> bool:
        """Called with the lock held: whether ``norm_key`` is a revoked device's connection the book still keeps.
        The clock is read only for a record whose disconnect came and whose keeping ends."""
        revoked = self._revoked.get(norm_key)
        if revoked is None:
            return False
        keep = self.revoked_connection_keep_s
        if revoked.released_at is None or keep is None or not math.isfinite(keep):
            return True
        now = self._finite_now()
        if now is None:
            return True
        until = _retention_deadline(revoked.released_at, keep)
        if until is None or now < until or (now - revoked.released_at) < keep:
            return True
        del self._revoked[norm_key]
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
        now = self._finite_now()
        if now is None:
            return Admission(False, "clock_invalid", "the book's clock must return a finite number"), None, None
        if now >= record.expires_at or pairing_lapsed(record.paired_at, record.last_accepted_at, now):
            return Admission(False, "device_expired"), None, None
        if type(scope) is not str:
            return Admission(False, "scope_refused", "a scope must be a string"), None, None
        if scope == MANAGE:
            return Admission(False, "scope_refused", "pairing never grants manage"), None, None
        if scope not in record.scopes:
            return Admission(False, "scope_refused", f"the device was not granted {scope!r}"), None, None
        return ADMITTED, record, now
