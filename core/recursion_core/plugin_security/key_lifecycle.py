"""Key rotation with an overlap window, quorum revocation and offline compromise recovery, over one SQLite store.

* ``KeyRotationManager``: a ``RotationStatement`` replaces one key of a role, signed by the outgoing key AND a
  majority of the witnesses. Both keys verify inside ``[not_before, overlap_until]``; after it the outgoing key is
  retired, and that is written down, so a clock set back does not undo it.
* ``QuorumRevocationLog``: a full revocation list moves forward only on a majority of distinct revokers.
* ``CompromiseRecoveryCeremony``: offline recovery keys, which hold no other role, revoke keys and replace the
  policy in one transaction bound to the digest of the policy they replace.

A quorum counts seats, not keys: during an overlap the two keys of one rotated witness are one vote. On the wire, in
lowercase hex, a key is ``<ed25519>[/<mldsa65>]`` and a signature is ``<key id>/<ed25519>[/<mldsa65>]``; a hybrid key
needs both. Times are whole seconds, kept as a floor only when a verified statement bounds them, so one wrong clock
reading cannot lock the store. Opening never creates a store (``create_lifecycle_store``, the installer's step), and
code running as the same user can rewrite it (``authority.py``, B17). Nothing here signs."""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
import threading
from dataclasses import dataclass, fields
from hashlib import sha256
from pathlib import Path
from typing import Callable, NamedTuple

from . import signing, stores
from .canonical import MAX_INT, canonical, parse
from .errors import Refused, refuse_sqlite_wal_bug

__all__ = ["CompromiseRecoveryCeremony", "KeyRotationManager", "LifecycleKey", "QuorumRevocationLog", "RecoveryPolicy",
           "QuorumRevocationPolicy", "RotationStatement", "check_window", "create_lifecycle_store", "signing_message"]

PROFILE, STORE_MAGIC = "csl-cj/v0", "csl-key-lifecycle/v0"
REVOCATION_SCHEMA, RECOVERY_SCHEMA = "csl-key-revocations/v1", "csl-key-recovery/v1"
MAX_KEYS, MAX_REVOKED, MAX_WIRE_BYTES, MAX_OVERLAP_S = 64, 4096, 1 << 20, 30 * 86400
_ROLE_FIELDS = {"publisher": "publishers", "witness": "witnesses", "revoker": "revokers", "anchor": "anchors"}
_PURPOSES = frozenset({"rotation-continuity", "rotation-cosign", "revocations", "recovery", *_ROLE_FIELDS})
_ITEM = re.compile(r"ed25519:(?:[0-9a-f]{32}|[0-9a-f]{64})|(?:mldsa65|hybrid|artifact):[0-9a-f]{64}")
_SIGNATURE = re.compile(r"(ed25519:[0-9a-f]{32}|hybrid:[0-9a-f]{64})/([0-9a-f]{128})(?:/([0-9a-f]{6618}))?")


def _refuse(wrong: bool, code: str, detail: str = "") -> None:
    if wrong:
        raise Refused(code, detail)


def _count(value: object, low: int, what: str, code: str = "trust_policy_invalid") -> int:
    _refuse(type(value) is not int or not low <= value <= MAX_INT, code, what)
    return value


def _text(value: object, pattern: str | re.Pattern, what: str, code: str = "trust_policy_invalid") -> re.Match:
    found = re.fullmatch(pattern, value) if type(value) is str else None
    _refuse(found is None, code, what)
    return found


def _encode(schema: str, body: dict) -> bytes:
    return canonical({"schema": schema, "profile": PROFILE, **body})


def _decode(raw: object, schema: str, names: set, code: str = "trust_policy_invalid") -> dict:
    """Strictly read one canonical statement holding exactly ``names`` beside its schema and profile."""
    value = parse(raw) if type(raw) is bytes and len(raw) <= MAX_WIRE_BYTES else None
    _refuse(type(value) is not dict or value.keys() != names | {"schema", "profile"}
            or value.pop("schema") != schema or value.pop("profile") != PROFILE, code, "fields")
    return value


def _revocations(raw: object, schema: str, names: set, code: str) -> tuple[dict, int, int, list]:
    """A list or a recovery bundle, with its epoch, its issue time and its sorted, distinct ids."""
    body = _decode(raw, schema, names | {"epoch", "issued_at", "revoked"}, code)
    items = body["revoked"]
    _refuse(type(items) is not list or len(items) > MAX_REVOKED, code, "entries")
    for item in items:
        _text(item, _ITEM, "entries", code)
    _refuse(any(a >= b for a, b in zip(items, items[1:])), code, "entries must be sorted and distinct")
    return body, _count(body["epoch"], 1, "epoch", code), _count(body["issued_at"], 0, "issued_at", code), items


def _short(item: str) -> str:
    """Ed25519 ids are written with 32 or 64 digits of one SHA-256; both name the key by the first 32."""
    return item[:40] if item.startswith("ed25519:") else item


def check_window(not_before: object, overlap_until: object, limit: int) -> None:
    """Refuse an overlap window that is empty, reversed or longer than ``limit`` seconds."""
    length = _count(overlap_until, 0, "overlap window") - _count(not_before, 0, "overlap window")
    _refuse(not 0 < length <= limit, "trust_policy_invalid", "overlap window")


@dataclass(frozen=True, slots=True)
class LifecycleKey:
    """One public key as lowercase hex: Ed25519, or the Ed25519 and ML-DSA-65 pair."""
    ed25519: str
    mldsa65: str | None = None

    def __post_init__(self) -> None:
        signing.parse_public_key(self.ed25519)
        if self.mldsa65 is not None:
            _text(self.mldsa65, r"[0-9a-f]{3904}", "ML-DSA-65 part", "hybrid_key_invalid")

    def __str__(self) -> str:
        return self.ed25519 if self.mldsa65 is None else f"{self.ed25519}/{self.mldsa65}"

    @property
    def ids(self) -> tuple[str, ...]:
        """The key id, then the id of each half. A hybrid pair's ids are the ones ``hybrid_trust`` gives it."""
        classical = signing.key_id(self.ed25519)
        if self.mldsa65 is None:
            return classical, classical
        ed, pq = bytes.fromhex(self.ed25519), bytes.fromhex(self.mldsa65)
        return ("hybrid:" + sha256(b"recursion.plugin.hybrid.key/v1\x00" + ed + pq).hexdigest(), classical,
                "mldsa65:" + sha256(pq).hexdigest())

    @property
    def key_id(self) -> str:
        return self.ids[0]


def _as_key(value: object) -> LifecycleKey:
    """A ``LifecycleKey``, a key's wire text, or a ``hybrid_trust.HybridKey`` where that module is present."""
    if type(value) is LifecycleKey:
        return value
    if type(value) is str:
        return LifecycleKey(*value.split("/", 1))
    try:
        from .hybrid_trust import HybridKey  # not in the wheel: no such key can exist there
    except ImportError:
        HybridKey = None
    _refuse(HybridKey is None or type(value) is not HybridKey, "hybrid_key_invalid", "not a public key")
    return LifecycleKey(value.ed25519.hex(), value.mldsa65.hex())


def _as_keys(value: object, what: str, quorum: int | None = None) -> tuple[LifecycleKey, ...]:
    """A tuple of keys. A ``quorum`` is more than half of at least two: no key decides alone, no two are disjoint."""
    _refuse(type(value) is not tuple or len(value) > MAX_KEYS, "trust_policy_invalid", what)
    _refuse(quorum is not None and (len(value) < 2 or not len(value) < 2 * quorum <= 2 * len(value)),
            "trust_policy_invalid", f"quorum must be a majority of the {what}")
    return tuple(map(_as_key, value))


def _distinct(holders: tuple) -> None:
    parts = [part for _, key in holders for part in key.ids[1:]]
    _refuse(len(set(parts)) != len(parts), "trust_policy_invalid", "a key part is reused across roles")


def signing_message(purpose: str, key: object, payload: bytes) -> bytes:
    """The bytes ``key`` signs (with each of its algorithms) for one purpose."""
    _refuse(type(purpose) is not str or purpose not in _PURPOSES or type(payload) is not bytes,
            "hybrid_envelope_invalid", "purpose or payload")
    return f"recursion.plugin.key-lifecycle.{purpose}/v1\0{PROFILE}\0{_as_key(key).key_id}\0".encode("ascii") + payload


def _verified(key: LifecycleKey, purpose: str, payload: bytes, held: re.Match) -> bool:
    """Whether every algorithm of ``key`` verifies. A missing backend raises its own refusal, never an answer."""
    named, classical, pq = held.groups()
    _refuse(named != key.key_id or (pq is None) != (key.mldsa65 is None),
            "hybrid_envelope_invalid", "the signature does not match the key's algorithms")
    message = signing_message(purpose, key, payload)
    return signing.verify(key.ed25519, classical, message) is True and (pq is None or signing.mldsa65_verifier()(
        bytes.fromhex(key.mldsa65), bytes.fromhex(pq), message) is True)


class _Statement:
    """A frozen dataclass whose fields are its canonical wire form: keys as text, tuples as lists."""
    __slots__ = ()

    def encode(self) -> bytes:
        return _encode(self.SCHEMA, {field.name: list(map(str, value)) if type(value) is tuple
                                     else str(value) if type(value) is LifecycleKey else value
                                     for field in fields(self) for value in (getattr(self, field.name),)})

    @classmethod
    def decode(cls, raw: object):
        body = _decode(raw, cls.SCHEMA, {field.name for field in fields(cls)})
        return cls(**{name: tuple(value) if type(value) is list else value for name, value in body.items()})

    @property
    def digest(self) -> str:
        return sha256(self.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class RotationStatement(_Statement):
    """Replace one key of one role. The outgoing key and the witnesses sign the exact bytes of ``encode()``."""
    SCHEMA = "csl-key-rotation/v1"
    role: str
    rotation_epoch: int
    outgoing_key_id: str
    incoming_key: LifecycleKey
    not_before: int
    overlap_until: int
    policy_digest: str

    def __post_init__(self) -> None:
        _refuse(type(self.role) is not str or self.role not in _ROLE_FIELDS, "trust_policy_invalid", "role")
        _count(self.rotation_epoch, 1, "rotation epoch")
        _text(self.outgoing_key_id, r"ed25519:[0-9a-f]{32}|hybrid:[0-9a-f]{64}", "outgoing key id")
        object.__setattr__(self, "incoming_key", _as_key(self.incoming_key))
        check_window(self.not_before, self.overlap_until, MAX_INT)
        _text(self.policy_digest, r"[0-9a-f]{64}", "policy digest")

    @property
    def incoming_key_id(self) -> str:
        return self.incoming_key.key_id


@dataclass(frozen=True, slots=True)
class QuorumRevocationPolicy(_Statement):
    """The active policy: who revokes, who cosigns rotations, and every key no other role may reuse."""
    SCHEMA = "csl-key-policy/v1"
    log_id: str
    revokers: tuple
    quorum: int
    max_age_s: int
    publishers: tuple = ()
    witnesses: tuple = ()
    witness_quorum: int = 0
    anchors: tuple = ()
    max_overlap_s: int = MAX_OVERLAP_S
    policy_epoch: int = 1

    def __post_init__(self) -> None:
        _text(self.log_id, r"[a-z0-9][a-z0-9._-]{0,63}", "log id")
        quorums = {"revokers": _count(self.quorum, 1, "quorum"),  # a policy may have no witnesses: then no rotation
                   "witnesses": _count(self.witness_quorum, 0, "witness quorum") or (0 if self.witnesses else None)}
        for name in _ROLE_FIELDS.values():
            object.__setattr__(self, name, _as_keys(getattr(self, name), name, quorums.get(name)))
        for name in ("max_age_s", "max_overlap_s", "policy_epoch"):
            _count(getattr(self, name), 1, name)
        _distinct(self.holders)

    @property
    def holders(self) -> tuple[tuple[str, LifecycleKey], ...]:
        return tuple((role, key) for role, name in _ROLE_FIELDS.items() for key in getattr(self, name))

    def revocation_list(self, epoch: int, issued_at: int, revoked: object) -> bytes:
        """The exact bytes the revokers sign for one full list."""
        return _encode(REVOCATION_SCHEMA, {"log_id": self.log_id, "policy_digest": self.digest, "epoch": epoch,
                                           "issued_at": issued_at, "revoked": sorted(revoked)})


@dataclass(frozen=True, slots=True)
class RecoveryPolicy:
    """The offline recovery keys, which share no key part with the active policy they can replace."""
    active: QuorumRevocationPolicy
    recovery_keys: tuple
    quorum: int

    def __post_init__(self) -> None:
        _refuse(type(self.active) is not QuorumRevocationPolicy, "trust_policy_invalid", "active policy")
        keys = _as_keys(self.recovery_keys, "recovery keys", _count(self.quorum, 1, "recovery quorum"))
        object.__setattr__(self, "recovery_keys", keys)
        _distinct(self.holders)
        _refuse(any(key.mldsa65 for _, key in self.active.holders) and not all(key.mldsa65 for key in keys),
                "hybrid_key_invalid", "a classical recovery key cannot replace hybrid keys")

    @property
    def holders(self) -> tuple[tuple[str, LifecycleKey], ...]:
        return (*self.active.holders, *(("recovery", key) for key in self.recovery_keys))

    @property
    def digest(self) -> str:
        """Names the recovery keys and their quorum only: these stay when the active policy is replaced."""
        return sha256(canonical([self.active.log_id, self.quorum, list(map(str, self.recovery_keys))])).hexdigest()

    @staticmethod
    def bundle(prior: QuorumRevocationPolicy, policy: QuorumRevocationPolicy, epoch: int, issued_at: int,
               revoked: object) -> bytes:
        """The exact bytes the recovery keys sign to replace ``prior``; ``epoch`` is the next revocation epoch."""
        return _encode(RECOVERY_SCHEMA, {"prior_policy_digest": prior.digest, "epoch": epoch, "issued_at": issued_at,
                                         "revoked": sorted(revoked), "policy": policy.encode().decode("ascii")})


def _open(db_path: str, *, new: bool = False) -> sqlite3.Connection:
    """Hold the file to the rules of every plugin store (``stores.check_store``), then open it, never creating it."""
    db = None
    try:
        stores.check_store(db_path, stores.REVOCATION_MAGIC)  # only picks its codes; this store's magic is read below
        refuse_sqlite_wal_bug()
        db = sqlite3.connect(Path(db_path).as_uri() + "?mode=rw", uri=True, isolation_level=None,
                             check_same_thread=False, timeout=30)
        db.execute("PRAGMA synchronous=FULL")
        found = new or db.execute("SELECT v FROM meta WHERE k='magic'").fetchone() == (STORE_MAGIC,)
        _refuse(not found, "revocation_store_invalid", "another store's magic")
        return db
    except BaseException as error:  # an interrupt too: no caller holds this connection yet
        if db is not None:
            db.close()
        if isinstance(error, sqlite3.Error) or getattr(error, "code", "") == "revocation_store_untrusted":
            raise Refused("revocation_store_invalid", str(error)) from None
        raise


_TABLES = """PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL); CREATE TABLE revoked (item TEXT PRIMARY KEY, epoch INTEGER);
CREATE TABLE key_parts (part TEXT PRIMARY KEY, role TEXT NOT NULL);
CREATE TABLE rotations (role TEXT NOT NULL, epoch INTEGER NOT NULL, outgoing TEXT NOT NULL UNIQUE,
 overlap_until INTEGER NOT NULL, retired INTEGER NOT NULL, policy_digest TEXT NOT NULL, body TEXT NOT NULL);"""


def create_lifecycle_store(db_path: str, policy: QuorumRevocationPolicy | RecoveryPolicy) -> None:
    """Installer step: a new store bound to its first policy and, for a ``RecoveryPolicy``, the recovery keys."""
    active, recovery = (policy.active, policy.digest) if type(policy) is RecoveryPolicy else (policy, "")
    _refuse(type(active) is not QuorumRevocationPolicy, "trust_policy_invalid", "policy")
    parts = [(part, role) for role, key in policy.holders for part in key.ids[1:]]
    meta = {"magic": STORE_MAGIC, "policy": active.encode().decode("ascii"), "policy_digest": active.digest,
            "recovery_digest": recovery, "epoch": "0", "issued": "0", "list_digest": "", "clock": "0"}
    refuse_sqlite_wal_bug()  # before the file is made
    taken = any(os.path.lexists(f"{db_path}{end}") for end in ("", *stores._SIDE_FILES))
    _refuse(taken, "revocation_store_invalid", "something is already at the store's path")
    os.close(os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    try:
        with contextlib.closing(_open(db_path, new=True)) as db:
            db.executescript(_TABLES)
            db.executemany("INSERT INTO key_parts VALUES (?, ?)", parts)
            db.executemany("INSERT INTO meta VALUES (?, ?)", meta.items())
            db.execute("COMMIT")
    except BaseException:
        stores._remove_temporaries(db_path)  # this call made the file
        raise


class _Seat(NamedTuple):
    seat: int              # the place in the policy this key votes for; a rotation keeps it
    key: LifecycleKey
    since: int = 0
    until: int = MAX_INT   # the end of the overlap, once the key is rotated out
    state: str = "live"    # or "revoked", "retired", "not yet valid"


class _Ratchet:
    """One connection and one lock. Every decision reads the store inside its own write transaction."""

    def __init__(self, policy: QuorumRevocationPolicy, *, clock: Callable[[], int], db_path: str) -> None:
        _refuse(type(policy) is not QuorumRevocationPolicy or not callable(clock), "trust_policy_invalid", "policy")
        self._policy, self._digest, self._clock = policy, policy.digest, clock
        self._lock, self._seen = threading.Lock(), 0
        self._db = _open(db_path)
        try:
            self.state  # refuses here, not at first use, when the store holds another policy
        except BaseException:
            self._db.close()
            raise

    def _current(self) -> QuorumRevocationPolicy:
        _refuse(self._get("policy_digest") != self._digest, "trust_policy_invalid", "not the store's active policy")
        return self._policy

    def _get(self, name: str) -> str:
        row = self._db.execute("SELECT v FROM meta WHERE k=?", (name,)).fetchone()
        _refuse(row is None, "revocation_store_invalid", "a field is missing")
        return row[0]

    def _set(self, **values: object) -> None:
        self._db.executemany("REPLACE INTO meta VALUES (?, ?)", [(k, str(v)) for k, v in values.items()])

    def _now(self) -> int:
        now = self._clock()
        _refuse(type(now) is not int or not max(self._seen, int(self._get("clock"))) <= now <= MAX_INT,
                "trust_clock_invalid", "not a whole second, or earlier than one already seen")
        self._seen = now
        return now

    @contextlib.contextmanager
    def _transaction(self):
        """Yield ``(now, active policy)``; commit on the way out, or roll everything back on any error."""
        with self._lock:
            try:
                # A commit of its own, apart from the caller's change, which may refuse: a retired key stays retired.
                self._db.execute("UPDATE rotations SET retired=1 WHERE retired=0 AND overlap_until<?", (self._now(),))
                self._db.execute("BEGIN IMMEDIATE")
                yield self._now(), self._current()  # the clock again: BEGIN can have waited for another handle
                self._db.execute("COMMIT")
            except BaseException as error:
                with contextlib.suppress(sqlite3.Error):  # the error that ended the change is the one raised
                    self._db.execute("ROLLBACK")
                if isinstance(error, sqlite3.Error):
                    raise Refused("revocation_not_durable", type(error).__name__) from None
                raise

    def _revoked(self) -> frozenset:
        return frozenset(_short(row[0]) for row in self._db.execute("SELECT item FROM revoked"))

    def _roster(self, policy: QuorumRevocationPolicy | RecoveryPolicy, role: str, now: int) -> dict[str, _Seat]:
        """Every key of a role under this policy, rotations applied in order, and whether each may sign now."""
        revoked = self._revoked()
        keys = [key for holder, key in policy.holders if holder == role]
        held = {key.key_id: _Seat(seat, key) for seat, key in enumerate(keys)}
        for body, retired in self._db.execute("SELECT body, retired FROM rotations WHERE role=? AND policy_digest=?"
                                              " ORDER BY epoch", (role, policy.digest)).fetchall():
            step = RotationStatement.decode(body.encode("ascii"))
            old = held.get(step.outgoing_key_id)
            _refuse(old is None, "revocation_store_invalid", "a rotation names no key")
            held[step.outgoing_key_id] = old._replace(until=-1 if retired else step.overlap_until)  # -1: for good
            held[step.incoming_key_id] = _Seat(old.seat, step.incoming_key, step.not_before)
        return {name: seat._replace(state="revoked" if not revoked.isdisjoint(seat.key.ids)
                                    else "retired" if now > seat.until
                                    else "not yet valid" if now < seat.since else "live")
                for name, seat in held.items()}

    @staticmethod
    def _quorum(roster: dict, purpose: str, payload: bytes, signatures: object, need: int,
                code: str = "checkpoint_signature_invalid") -> None:
        """Every signature must be a listed seat's, once, and verify; only live keys count toward ``need``."""
        _refuse(type(signatures) is not tuple or len(signatures) > MAX_KEYS or need < 1, "checkpoint_quorum", purpose)
        seats, counted = set(), 0
        for signature in signatures:
            held = _text(signature, _SIGNATURE, "signature", "hybrid_envelope_invalid")
            entry = roster.get(held[1])
            _refuse(entry is None, "checkpoint_unknown_witness", purpose)
            _refuse(entry.seat in seats, "checkpoint_duplicate_witness", purpose)
            _refuse(not _verified(entry.key, purpose, payload, held), code, purpose)
            seats.add(entry.seat)
            counted += entry.state == "live"
        _refuse(counted < need, "checkpoint_quorum", f"{purpose}: {counted} of {need}")

    def _claim(self, key: LifecycleKey, role: str, *, new: bool) -> None:
        """Record each half of a key for its role. A half another role (or, when ``new``, any key) had refuses."""
        for part in key.ids[1:]:
            row = self._db.execute("SELECT role FROM key_parts WHERE part=?", (part,)).fetchone()
            _refuse(row is not None and (new or row[0] != role), "trust_policy_invalid", "a key part is reused")
            self._db.execute("INSERT OR IGNORE INTO key_parts VALUES (?, ?)", (part, role))
        gone = self._db.execute("SELECT 1 FROM rotations WHERE outgoing=?", (key.key_id,)).fetchone()
        _refuse(gone is not None, "trust_policy_invalid", "a key that was rotated out is reused")

    def _revoke(self, items: list, epoch: int, issued: int, body: bytes) -> None:
        self._db.executemany("INSERT OR IGNORE INTO revoked VALUES (?, ?)", [(item, epoch) for item in items])
        self._set(epoch=epoch, issued=issued, clock=max(issued, int(self._get("clock"))),
                  list_digest=sha256(body).hexdigest())

    @property
    def state(self) -> tuple[QuorumRevocationPolicy, int, frozenset]:
        """(active policy, revocation epoch, every revoked id as the lists wrote it), read together."""
        with self._transaction() as (_, policy):
            return policy, int(self._get("epoch")), frozenset(x for x, in self._db.execute("SELECT item FROM revoked"))

    def close(self) -> None:
        with self._lock:
            self._db.close()


class KeyRotationManager(_Ratchet):
    """Rotates the keys of a policy's roles and says which of them may sign now."""

    def rotate(self, statement: bytes, continuity: str, cosignatures: tuple) -> int:
        """Apply one rotation; return its epoch. ``statement`` may be accepted before its window opens."""
        given, code = RotationStatement.decode(statement), "trust_policy_invalid"
        role, epoch, incoming, body = given.role, given.rotation_epoch, given.incoming_key, statement.decode("ascii")
        with self._transaction() as (now, policy):
            _refuse(given.policy_digest != self._digest, code, "policy digest")
            check_window(given.not_before, given.overlap_until, policy.max_overlap_s)
            _refuse(now > given.overlap_until, code, "the overlap window has passed")
            rows = dict(self._db.execute("SELECT epoch, body FROM rotations WHERE role=?", (role,)))
            _refuse(rows.get(epoch, body) != body, "revocations_equivocation", "rotation epoch")
            _refuse(epoch <= max(rows, default=0), "revocations_rollback", "rotation epoch")
            roster = self._roster(policy, role, now)
            outgoing = roster.get(given.outgoing_key_id)
            _refuse(outgoing is None or outgoing.until != MAX_INT, code, "the outgoing key does not hold this role")
            _refuse(outgoing.state == "revoked" or not self._revoked().isdisjoint(incoming.ids), "signer_key_revoked")
            downgrade = incoming.mldsa65 is None and any(seat.key.mldsa65 for seat in roster.values())
            _refuse(downgrade, "hybrid_key_invalid", "a hybrid role cannot rotate to a classical key")
            self._quorum({given.outgoing_key_id: outgoing}, "rotation-continuity", statement, (continuity,), 1)
            self._quorum(self._roster(policy, "witness", now), "rotation-cosign", statement, cosignatures,
                         policy.witness_quorum)
            self._claim(incoming, role, new=True)
            self._db.execute("INSERT INTO rotations VALUES (?, ?, ?, ?, 0, ?, ?)", (
                role, epoch, given.outgoing_key_id, given.overlap_until, self._digest, body))
            self._set(clock=now)  # not past the signed end of the window
            return epoch

    def verify(self, role: str, payload: bytes, signature: str) -> str:
        """The id of the live key of ``role`` that signed ``payload``, or a refusal. Ask again for each use."""
        _refuse(type(role) is not str or role not in _ROLE_FIELDS, "trust_policy_invalid", "role")
        held = _text(signature, _SIGNATURE, "signature", "hybrid_envelope_invalid")
        with self._transaction() as (now, policy):
            entry = self._roster(policy, role, now).get(held[1])
        _refuse(entry is None, "trust_policy_invalid", "the key does not hold this role")
        _refuse(entry.state != "live", "signer_key_revoked", entry.state)
        _refuse(not _verified(entry.key, role, payload, held), "checkpoint_signature_invalid", role)
        return held[1]


class QuorumRevocationLog(_Ratchet):
    """The revoked set, moved forward only by a majority of distinct, unrevoked revokers."""

    def observe(self, body: bytes, signatures: tuple) -> int:
        """Take one signed full list; return its epoch. The list already held is accepted again unchanged."""
        code = "revocations_invalid"
        obj, epoch, issued, items = _revocations(body, REVOCATION_SCHEMA, {"log_id", "policy_digest"}, code)
        with self._transaction() as (now, policy):
            _refuse((obj["log_id"], obj["policy_digest"]) != (policy.log_id, self._digest), code, "another policy")
            self._quorum(self._roster(policy, "revoker", now), "revocations", body, signatures, policy.quorum,
                         "revocations_signature_invalid")
            _refuse(not 0 <= now - issued <= policy.max_age_s, "revocations_not_fresh")
            held = int(self._get("epoch"))
            _refuse(epoch == held and sha256(body).hexdigest() != self._get("list_digest"), "revocations_equivocation")
            _refuse(epoch < held or issued < int(self._get("issued")), "revocations_rollback")
            _refuse(not self._revoked() <= set(map(_short, items)), "revocations_shrank")
            self._revoke(items, epoch, issued, body)
        return epoch

    def check(self, subject: object) -> int:
        """Refuse a revoked key or id, and refuse to answer "not revoked" from a missing or stale list."""
        ids = (_short(subject),) if type(subject) is str and _ITEM.fullmatch(subject) else _as_key(subject).ids
        with self._transaction() as (now, policy):
            _refuse(not self._revoked().isdisjoint(ids), "signer_key_revoked", ids[0])
            epoch = int(self._get("epoch"))
            _refuse(epoch == 0, "revocations_missing")
            _refuse(not 0 <= now - int(self._get("issued")) <= policy.max_age_s, "revocations_not_fresh")
            return epoch


class CompromiseRecoveryCeremony(_Ratchet):
    """Replaces a compromised policy. The store's policy wins over the one this was built with, so a restart with
    the host's first configuration continues from the last recovery and never goes back before it."""

    def __init__(self, policy: RecoveryPolicy, *, clock: Callable[[], int], db_path: str) -> None:
        _refuse(type(policy) is not RecoveryPolicy, "trust_policy_invalid", "recovery policy")
        self._recovery = policy
        super().__init__(policy.active, clock=clock, db_path=db_path)

    def _current(self) -> QuorumRevocationPolicy:
        held, known = QuorumRevocationPolicy.decode(self._get("policy").encode("ascii")), self._policy.policy_epoch
        _refuse(self._get("recovery_digest") != self._recovery.digest, "trust_policy_invalid", "other recovery keys")
        _refuse(known > held.policy_epoch, "revocations_rollback", "the store is older than the configured policy")
        _refuse(known == held.policy_epoch and held.digest != self._digest, "trust_policy_invalid", "another policy")
        return held

    def execute(self, bundle: bytes, signatures: tuple) -> tuple[int, int]:
        """Revoke and replace in one transaction; return the new (policy epoch, revocation epoch). Both must be the
        very next ones and the prior policy digest must match, so no bundle applies twice or out of order. A bundle
        has no maximum age: offline signing takes as long as it takes."""
        code = "trust_policy_invalid"
        obj, epoch, issued, items = _revocations(bundle, RECOVERY_SCHEMA, {"prior_policy_digest", "policy"}, code)
        policy = QuorumRevocationPolicy.decode(obj["policy"].encode("ascii") if type(obj["policy"]) is str else None)
        with self._transaction() as (now, prior):
            keyholders, need = self._roster(self._recovery, "recovery", now), self._recovery.quorum
            self._quorum(keyholders, "recovery", bundle, signatures, need)
            following = prior.policy_epoch + 1, int(self._get("epoch")) + 1
            _refuse((policy.policy_epoch, epoch) != following, "revocations_rollback", "not the next epochs")
            _refuse((obj["prior_policy_digest"], policy.log_id) != (prior.digest, prior.log_id), code, "another policy")
            _refuse(not int(self._get("issued")) <= issued <= now, "revocations_not_fresh", "recovery bundle")
            _refuse(not items, code, "a recovery names at least one compromised key")
            revoked = self._revoked() | set(map(_short, items))
            for role, name in _ROLE_FIELDS.items():
                before, after = self._roster(prior, role, now), getattr(policy, name)
                classical = [key for key in after if key.mldsa65 is None]
                _refuse(any(seat.key.mldsa65 for seat in before.values()) and after != () and (
                    len(classical) == len(after) or any(key.key_id not in before for key in classical)),
                        "hybrid_key_invalid", "a hybrid role cannot return to classical keys")
                for key in after:
                    _refuse(not revoked.isdisjoint(key.ids), "signer_key_revoked", "the new policy holds a revoked key")
                    self._claim(key, role, new=False)
            self._revoke(items, epoch, issued, bundle)
            self._set(policy=obj["policy"], policy_digest=policy.digest)
        return following
