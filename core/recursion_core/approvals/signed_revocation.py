"""Signed approvals, checked so that anything unproven is refused, and the monotonic store of revocations.

A signed approval is a canonical JSON payload (``build_payload``) and a signature over ``signing_message``: the
domain tag ``APPROVAL_DOMAIN``, one NUL byte, then the payload bytes. ``ApprovalVerifier.verify`` returns one
``VerifiedApproval`` or raises ``SignedApprovalRefused`` with a stable ``reason`` (one of ``APPROVAL_REASONS``).
It refuses by default:

* The payload must be the exact canonical bytes (RFC 8785 for this shape) of an object with exactly the members
  of ``FIELDS``: printable ASCII only (so in NFC by construction), sorted keys, no white space, no duplicate
  member, no fraction or exponent, no escape that the canonical form would not write. ``domain`` must be
  ``APPROVAL_DOMAIN`` and ``schema_version`` must be ``SCHEMA_VERSION``. The nonce is 16 to 32 bytes of
  lowercase hex; the resource digest is a lowercase SHA-256 hex digest.
* ``issued_at`` and ``expires_at`` are ``YYYY-MM-DDTHH:MM:SSZ`` on the proleptic Gregorian calendar, from 1970
  on, with no leap second and no offset but ``Z``. The clock must return an aware ``datetime``. Expiry is
  exclusive and is given no skew; ``issued_at`` may lead the clock by at most ``max_skew_s``; the lifetime is
  positive and at most ``max_lifetime_s``.
* The key must be one the host listed (``TrustedKey``), under the algorithm the payload names. This module holds
  no private key and does no signature arithmetic: the host's ``SignatureBackend`` (an Ed25519 or a hybrid
  Ed25519 + ML-DSA-65 implementation) does (finding 799-F2). Before the backend is called, the Ed25519 part is
  screened: exact lengths, ``S < L``, and an ``R`` (and, when a key is listed, an ``A``) that is a canonical
  encoding and not one of the eight points of small order. A backend that raises, or that answers anything but
  ``True``, is a refusal.
* The revocation store is read only once the signature holds, so an unsigned request learns nothing from it. A
  revoked key or approval is refused, and so is every state of the store that cannot be shown to be current.

``RevocationStore`` keeps revocations in an SQLite database in WAL mode (``synchronous=FULL``,
``foreign_keys=ON``, ``temp_store=MEMORY``, ``trusted_schema=OFF``, STRICT tables, triggers that refuse an
UPDATE or a DELETE). Every entry carries its ``epoch`` and ``seq`` and the SHA-256 of the entry before it, under
the domain tag ``CHAIN_DOMAIN``. Beside the database an anchor file holds the store id and the head the store
last reached. It is rewritten (temporary file, fsync, ``os.replace``) after each entry, while the database's
write lock is held, so two writers never move it backwards.

* ``initialize`` builds the database under a temporary name, renames it into place, then writes the anchor.
  ``open`` never creates a database: an anchor whose database is gone is ``store_missing`` and a database whose
  anchor is gone is ``anchor_missing``. SQLite is opened with ``mode=rw``, which cannot create a file either.
* At open the whole chain is checked from its genesis entry. The anchor's head must lie on it (a database
  behind its anchor is ``store_rolled_back``) and the epoch must reach ``min_epoch``. A database ahead of its
  anchor (a write cut off between its commit and its anchor) is taken, and the anchor is moved up to it.
* Every folder above the database and the anchor is read with ``os.lstat`` once, at open: a symbolic link, an
  NTFS junction or any other reparse point is ``path_linked``. The files (and the ``-wal``, ``-shm`` and
  ``-journal`` files beside the database) must be regular files with one hard link. Each later call makes four
  ``os.lstat`` calls in place of that walk (finding 799-F1): the database must still be the same file (device
  and inode), and no file may have become a link or gained a hard link.
* On a native Windows host a path must start with a drive letter and a separator. A path that starts at the root
  of the current drive is ``path_no_drive`` (finding 799-F3); a drive-relative, UNC or device path, an
  alternate data stream, a reserved device name (``COM`` and ``LPT`` with a superscript digit as well) and a
  trailing dot or space are refused as well.
* After open, a call reads only the entries past the head it holds and checks that they extend it. A refusal
  that shows the store went backwards or was rewritten is latched: that store object refuses from then on.
  ``audit`` repeats the checks of open on demand (the schema with its triggers, SQLite's quick check, the whole
  chain from genesis and the anchor) and latches what it refuses.
* One lock per store orders its calls, so threads may share it, with the GIL or without it. A process opens a
  database once: a second ``open`` of the same file is ``store_busy`` before it connects, until ``shutdown``.
* ``shutdown``, and every ``initialize`` or ``open`` that is refused, releases its SQLite connection at once,
  even while something else still holds a reference to it, so a Windows host can rename or remove the files.

Limits: the folder that holds the store must be writable only by its owner. The checks see links and swaps that
are in place when they run; they cannot stop a swap made between two system calls, nor tell a restored copy of
both the database and the anchor from the real ones (pin ``min_epoch`` for that). Standard library only.
Nothing is sent anywhere.
"""

from __future__ import annotations

import hashlib
import json
import ntpath
import os
import pathlib
import posixpath
import re
import secrets
import sqlite3
import stat
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Protocol

__all__ = [
    "ALG_SIZES", "APPROVAL_DOMAIN", "APPROVAL_REASONS", "CHAIN_DOMAIN", "DEFAULT_MAX_LIFETIME_S",
    "DEFAULT_MAX_SKEW_S", "ED25519", "ED25519_L", "ED25519_P", "FIELDS", "HYBRID_ED25519_MLDSA65",
    "MAX_PAYLOAD_BYTES", "NATIVE_NT", "SCHEMA_VERSION", "SMALL_ORDER_Y", "STORE_REASONS", "ApprovalVerifier",
    "RevocationEntry", "RevocationStore", "RevocationStoreRefused", "SignatureBackend", "SignedApproval",
    "SignedApprovalConfigError", "SignedApprovalRefused", "StoreHead", "TrustedKey", "VerifiedApproval",
    "build_payload", "canonical_bytes", "path_refusal", "point_problem", "signing_message", "utc_stamp",
]

SCHEMA_VERSION = 1
APPROVAL_DOMAIN = "recursion.approval.signed.v1"
CHAIN_DOMAIN = "recursion.approval.revocation.v1"
ED25519 = "ed25519"
HYBRID_ED25519_MLDSA65 = "ed25519+ml-dsa-65"
# (public key bytes, signature bytes) per algorithm; a hybrid key or signature starts with its Ed25519 part.
ALG_SIZES = MappingProxyType({ED25519: (32, 64), HYBRID_ED25519_MLDSA65: (32 + 1952, 64 + 3309)})
MAX_PAYLOAD_BYTES = 4096
MAX_ANCHOR_BYTES = 1024
DEFAULT_MAX_SKEW_S = 30
DEFAULT_MAX_LIFETIME_S = 3600
MAX_SKEW_CAP_S = 300
MAX_LIFETIME_CAP_S = 7 * 86400
ED25519_P = 2**255 - 19
ED25519_L = 2**252 + 27742317777372353535851937790883648493
_Y8 = 2707385501144840649318225287225658788936804267575313519463743609750303402022  # y of a point of order 8
# The y of every point of the 8-torsion subgroup: orders 1 and 2 (y = 1, p - 1), 4 (y = 0) and 8.
SMALL_ORDER_Y = frozenset({0, 1, ED25519_P - 1, _Y8, ED25519_P - _Y8})
# A real Windows host: the simulation of Windows on a POSIX host keeps posixpath, so it is not one.
NATIVE_NT = sys.platform == "win32" and os.name == "nt" and os.path is ntpath

FIELDS = frozenset({"action", "alg", "approval_id", "domain", "expires_at", "issued_at", "key_id", "nonce",
                    "resource_digest", "schema_version", "subject"})
APPROVAL_REASONS = frozenset({
    "payload_shape", "payload_too_large", "payload_not_ascii", "payload_not_json", "payload_not_object",
    "payload_not_canonical", "schema_version", "domain_mismatch", "alg_unsupported", "timestamp_invalid",
    "lifetime_invalid", "clock_invalid", "not_yet_valid", "expired", "key_unknown", "alg_mismatch",
    "signature_length", "signature_noncanonical", "signature_small_order", "backend_error", "signature_invalid",
    "revocation_unavailable", "key_revoked", "approval_revoked",
})
STORE_REASONS = frozenset({
    "path_invalid", "path_no_drive", "path_not_absolute", "path_not_normal", "path_alias", "path_reserved",
    "path_missing", "path_linked", "path_not_file", "path_hard_linked", "store_absent", "store_exists",
    "store_missing", "anchor_missing", "anchor_invalid", "anchor_mismatch", "anchor_write_failed", "store_busy",
    "store_unreadable", "store_pragma", "store_schema", "store_integrity", "chain_broken", "chain_mismatch",
    "store_rolled_back", "epoch_rolled_back", "epoch_invalid", "store_replaced", "store_shut_down",
    "target_invalid", "clock_invalid", "write_failed",
})

_APPROVAL_TAG = APPROVAL_DOMAIN.encode("ascii") + b"\x00"
_CHAIN_TAG = CHAIN_DOMAIN.encode("ascii") + b"\x00"
_ZERO_HASH = "0" * 64
_Y_MASK = (1 << 255) - 1
_MAX_INT = 2**53 - 1
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SECOND = timedelta(seconds=1)
_MAX_SECONDS = (datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc) - _EPOCH) // _SECOND
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)
_ACTION = re.compile(r"[a-z][a-z0-9_.]{0,63}", re.ASCII)
_SUBJECT = re.compile(r"[ -~]{1,256}", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_HEX32 = re.compile(r"[0-9a-f]{32}", re.ASCII)
_NONCE = re.compile(r"(?:[0-9a-f]{2}){16,32}", re.ASCII)
_STAMP = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z", re.ASCII)
_ANCHOR_FIELDS = frozenset({"epoch", "head", "schema_version", "seq", "store_id"})
# Windows also reserves COM and LPT followed by a superscript 1, 2 or 3 (so does ntpath.isreserved from 3.13).
_NT_RESERVED = frozenset(["con", "prn", "aux", "nul", "conin$", "conout$", "clock$"]
                         + [f"{name}{n}" for name in ("com", "lpt")
                            for n in (*range(1, 10), "\u00b9", "\u00b2", "\u00b3")])
_NT_BAD = frozenset('<>"|?*:')
_REPARSE = stat.FILE_ATTRIBUTE_REPARSE_POINT
_SIDECARS = ("-wal", "-shm", "-journal")
_ROWS_FROM = "SELECT seq, epoch, kind, target, revoked_at, prev, hash FROM revocations WHERE seq >= ? ORDER BY seq"
_INSERT = "INSERT INTO revocations (seq, epoch, kind, target, revoked_at, prev, hash) VALUES (?, ?, ?, ?, ?, ?, ?)"
_SCHEMA = frozenset({
    ("table", "store_meta", "CREATE TABLE store_meta (name TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL) STRICT"),
    ("table", "revocations",
     "CREATE TABLE revocations (seq INTEGER PRIMARY KEY NOT NULL CHECK (seq >= 0), "
     "epoch INTEGER NOT NULL CHECK (epoch >= 0), "
     "kind TEXT NOT NULL CHECK (kind IN ('genesis', 'approval', 'key', 'epoch')), target TEXT NOT NULL, "
     "revoked_at TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL UNIQUE) STRICT"),
    ("index", "revocations_by_target", "CREATE INDEX revocations_by_target ON revocations (kind, target)"),
    ("trigger", "revocations_no_update",
     "CREATE TRIGGER revocations_no_update BEFORE UPDATE ON revocations "
     "BEGIN SELECT RAISE(ABORT, 'revocations are append only'); END"),
    ("trigger", "revocations_no_delete",
     "CREATE TRIGGER revocations_no_delete BEFORE DELETE ON revocations "
     "BEGIN SELECT RAISE(ABORT, 'revocations are append only'); END"),
    ("trigger", "store_meta_no_update",
     "CREATE TRIGGER store_meta_no_update BEFORE UPDATE ON store_meta "
     "BEGIN SELECT RAISE(ABORT, 'store metadata is written once'); END"),
    ("trigger", "store_meta_no_delete",
     "CREATE TRIGGER store_meta_no_delete BEFORE DELETE ON store_meta "
     "BEGIN SELECT RAISE(ABORT, 'store metadata is written once'); END"),
})
# Applied in this order and read back; a value SQLite did not take refuses the store.
_PRAGMAS = (("journal_mode", "WAL", "wal"), ("synchronous", "FULL", 2), ("foreign_keys", "ON", 1),
            ("temp_store", "MEMORY", 2), ("trusted_schema", "OFF", 0))

_OPEN_LOCK = threading.Lock()
_OPEN_STORES: weakref.WeakValueDictionary = weakref.WeakValueDictionary()  # (st_dev, st_ino) -> open store


class SignedApprovalRefused(Exception):
    """An approval this module does not honour. ``reason`` is one of ``APPROVAL_REASONS``."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class RevocationStoreRefused(Exception):
    """A store this module does not use, or a change it does not make. ``reason`` is one of ``STORE_REASONS``."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class SignedApprovalConfigError(ValueError):
    """A verifier or a key the caller set up wrongly; raised when it is built, never while verifying."""


class _Malformed(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SignatureBackend(Protocol):
    """The host's signature check. It returns ``True`` only for a signature it verified; anything else refuses."""

    def verify(self, alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    alg: str
    public_key: bytes


@dataclass(frozen=True)
class SignedApproval:
    payload: bytes
    signature: bytes


@dataclass(frozen=True)
class VerifiedApproval:
    approval_id: str
    key_id: str
    alg: str
    subject: str
    action: str
    resource_digest: str
    nonce: str
    issued_at: str
    expires_at: str
    payload_sha256: str
    store_seq: int


@dataclass(frozen=True)
class StoreHead:
    epoch: int
    seq: int
    head: str


@dataclass(frozen=True)
class RevocationEntry:
    seq: int
    epoch: int
    kind: str
    target: str
    revoked_at: str
    prev: str
    hash: str


def canonical_bytes(value: dict) -> bytes:
    """RFC 8785 bytes of an object whose members are ASCII strings and integers below 2**53."""

    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def signing_message(payload: bytes) -> bytes:
    """The bytes a key signs for ``payload``: the approval domain tag, one NUL byte, then the payload."""

    return _APPROVAL_TAG + payload


def point_problem(encoding: bytes) -> str | None:
    """``noncanonical`` or ``small_order`` for an Ed25519 point encoding this module refuses, else ``None``.

    Only a ``bytes`` of exactly 32 bytes can encode a point: any other value (shorter, longer, empty, or not
    ``bytes`` at all) is ``noncanonical``.
    """

    if type(encoding) is not bytes or len(encoding) != 32:
        return "noncanonical"
    y = int.from_bytes(encoding, "little") & _Y_MASK
    if y >= ED25519_P:
        return "noncanonical"
    if y in SMALL_ORDER_Y:
        return "small_order"
    return None


def _pairs(pairs: list) -> dict:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate member")
    return found


def _no_fraction(text: str):
    raise ValueError("a number that is not an integer")


def _parse_canonical(raw: bytes, limit: int) -> dict:
    if len(raw) > limit:
        raise _Malformed("too_large")
    if not raw.isascii() or not raw.decode("ascii").isprintable():
        raise _Malformed("not_ascii")
    try:
        found = json.loads(raw, object_pairs_hook=_pairs, parse_float=_no_fraction, parse_constant=_no_fraction)
    except (ValueError, RecursionError):
        raise _Malformed("not_json") from None
    if type(found) is not dict:
        raise _Malformed("not_object")
    try:
        again = canonical_bytes(found)
    except (TypeError, ValueError):
        raise _Malformed("not_json") from None
    if again != raw:
        raise _Malformed("not_canonical")
    return found


def _text(value) -> bool:
    return type(value) is str and value.isascii() and value.isprintable()


def _count(value) -> bool:
    return type(value) is int and 0 <= value <= _MAX_INT


def _stamp_seconds(text) -> int | None:
    """Seconds since 1970 for ``YYYY-MM-DDTHH:MM:SSZ`` on the Gregorian calendar, else ``None``."""

    found = _STAMP.fullmatch(text) if type(text) is str else None
    if found is None:
        return None
    year, month, day, hour, minute, second = (int(part) for part in found.groups())
    if year < 1970:
        return None
    try:
        when = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
    return (when - _EPOCH) // _SECOND


def _aware_seconds(when) -> int | None:
    if not isinstance(when, datetime):
        return None
    try:
        if when.utcoffset() is None:
            return None
        seconds = (when - _EPOCH) // _SECOND
    except (ArithmeticError, TypeError, ValueError):
        return None
    return seconds if 0 <= seconds <= _MAX_SECONDS else None


def _format_seconds(seconds: int) -> str:
    when = _EPOCH + timedelta(seconds=seconds)
    return (f"{when.year:04d}-{when.month:02d}-{when.day:02d}T"
            f"{when.hour:02d}:{when.minute:02d}:{when.second:02d}Z")


def utc_stamp(when: datetime) -> str:
    """``when`` (an aware ``datetime``) as ``YYYY-MM-DDTHH:MM:SSZ``, whole seconds rounded down."""

    seconds = _aware_seconds(when)
    if seconds is None:
        raise SignedApprovalRefused("clock_invalid", "an aware datetime from 1970 to 9999 is needed")
    return _format_seconds(seconds)


def _approval_problem(fields: dict) -> str | None:
    if fields.keys() != FIELDS or type(fields["schema_version"]) is not int:
        return "payload_shape"
    if not all(_text(value) for name, value in fields.items() if name != "schema_version"):
        return "payload_shape"
    if fields["schema_version"] != SCHEMA_VERSION:
        return "schema_version"
    if fields["domain"] != APPROVAL_DOMAIN:
        return "domain_mismatch"
    if fields["alg"] not in ALG_SIZES:
        return "alg_unsupported"
    if not (_ID.fullmatch(fields["approval_id"]) and _ID.fullmatch(fields["key_id"])
            and _ACTION.fullmatch(fields["action"]) and _SUBJECT.fullmatch(fields["subject"])
            and _HEX64.fullmatch(fields["resource_digest"]) and _NONCE.fullmatch(fields["nonce"])):
        return "payload_shape"
    return None


def build_payload(*, approval_id: str, key_id: str, alg: str, subject: str, action: str, resource_digest: str,
                  nonce: str, issued_at: str, expires_at: str) -> bytes:
    """The canonical payload bytes an issuer signs (through ``signing_message``); refused as ``verify`` would."""

    fields = {"action": action, "alg": alg, "approval_id": approval_id, "domain": APPROVAL_DOMAIN,
              "expires_at": expires_at, "issued_at": issued_at, "key_id": key_id, "nonce": nonce,
              "resource_digest": resource_digest, "schema_version": SCHEMA_VERSION, "subject": subject}
    problem = _approval_problem(fields)
    if problem is not None:
        raise SignedApprovalRefused(problem)
    if _stamp_seconds(issued_at) is None or _stamp_seconds(expires_at) is None:
        raise SignedApprovalRefused("timestamp_invalid")
    return canonical_bytes(fields)


def _key_problem(key) -> str | None:
    if type(key) is not TrustedKey or type(key.key_id) is not str or not _ID.fullmatch(key.key_id):
        return "a TrustedKey with a lowercase id is needed"
    if key.alg not in ALG_SIZES:
        return f"the algorithm of {key.key_id} is not one of {sorted(ALG_SIZES)}"
    if type(key.public_key) is not bytes or len(key.public_key) != ALG_SIZES[key.alg][0]:
        return f"the public key of {key.key_id} is not {ALG_SIZES[key.alg][0]} bytes"
    problem = point_problem(key.public_key[:32])
    if problem is not None:
        return f"the Ed25519 public key of {key.key_id} is {problem}"
    return None


class ApprovalVerifier:
    """Verifies signed approvals against listed keys, a host signature backend and a revocation store."""

    def __init__(self, keys: Iterable[TrustedKey], backend: SignatureBackend, store: RevocationStore, *,
                 clock: Callable[[], datetime] | None = None, max_skew_s: int = DEFAULT_MAX_SKEW_S,
                 max_lifetime_s: int = DEFAULT_MAX_LIFETIME_S) -> None:
        ring = {}
        for key in keys:
            problem = _key_problem(key)
            if problem is not None:
                raise SignedApprovalConfigError(problem)
            if key.key_id in ring:
                raise SignedApprovalConfigError(f"the key id {key.key_id} is listed twice")
            ring[key.key_id] = key
        if not callable(getattr(backend, "verify", None)):
            raise SignedApprovalConfigError("a signature backend with a verify method is needed")
        if not isinstance(store, RevocationStore):
            raise SignedApprovalConfigError("a RevocationStore is needed: no approval is honoured unchecked")
        if clock is not None and not callable(clock):
            raise SignedApprovalConfigError("the clock must be callable")
        if type(max_skew_s) is not int or not 0 <= max_skew_s <= MAX_SKEW_CAP_S:
            raise SignedApprovalConfigError(f"max_skew_s must be an int from 0 to {MAX_SKEW_CAP_S}")
        if type(max_lifetime_s) is not int or not 1 <= max_lifetime_s <= MAX_LIFETIME_CAP_S:
            raise SignedApprovalConfigError(f"max_lifetime_s must be an int from 1 to {MAX_LIFETIME_CAP_S}")
        self._keys = MappingProxyType(ring)
        self._backend = backend
        self._store = store
        self._clock = clock if clock is not None else _utc_now
        self._max_skew_s = max_skew_s
        self._max_lifetime_s = max_lifetime_s

    def verify(self, approval: SignedApproval) -> VerifiedApproval:
        """The approval's verified content, or ``SignedApprovalRefused``; the cheapest checks come first."""

        if type(approval) is not SignedApproval or type(approval.payload) is not bytes \
                or type(approval.signature) is not bytes:
            raise SignedApprovalRefused("payload_shape", "a SignedApproval of bytes is needed")
        payload, signature = approval.payload, approval.signature
        try:
            fields = _parse_canonical(payload, MAX_PAYLOAD_BYTES)
        except _Malformed as error:
            raise SignedApprovalRefused("payload_" + error.code) from None
        problem = _approval_problem(fields)
        if problem is not None:
            raise SignedApprovalRefused(problem)
        issued_s, expires_s = _stamp_seconds(fields["issued_at"]), _stamp_seconds(fields["expires_at"])
        if issued_s is None or expires_s is None:
            raise SignedApprovalRefused("timestamp_invalid")
        if expires_s <= issued_s or expires_s - issued_s > self._max_lifetime_s:
            raise SignedApprovalRefused("lifetime_invalid")
        try:
            now_s = _aware_seconds(self._clock())
        except Exception:  # noqa: BLE001  a clock that raises tells no time: refused
            now_s = None
        if now_s is None:
            raise SignedApprovalRefused("clock_invalid")
        if issued_s > now_s + self._max_skew_s:
            raise SignedApprovalRefused("not_yet_valid")
        if now_s >= expires_s:
            raise SignedApprovalRefused("expired")
        key = self._keys.get(fields["key_id"])
        if key is None:
            raise SignedApprovalRefused("key_unknown")
        if key.alg != fields["alg"]:
            raise SignedApprovalRefused("alg_mismatch")
        if len(signature) != ALG_SIZES[key.alg][1]:
            raise SignedApprovalRefused("signature_length")
        if int.from_bytes(signature[32:64], "little") >= ED25519_L:
            raise SignedApprovalRefused("signature_noncanonical", "S is not below L")
        r_problem = point_problem(signature[:32])
        if r_problem is not None:
            raise SignedApprovalRefused("signature_" + r_problem, "R")
        try:
            verdict = self._backend.verify(key.alg, key.public_key, signing_message(payload), signature)
        except Exception as error:  # noqa: BLE001  a backend that fails proves nothing: refused
            raise SignedApprovalRefused("backend_error", type(error).__name__) from None
        if verdict is not True:
            raise SignedApprovalRefused("signature_invalid")
        try:
            key_revoked, approval_revoked, head = self._store.status(fields["key_id"], fields["approval_id"])
        except RevocationStoreRefused as error:
            raise SignedApprovalRefused("revocation_unavailable", error.reason) from None
        if key_revoked:
            raise SignedApprovalRefused("key_revoked")
        if approval_revoked:
            raise SignedApprovalRefused("approval_revoked")
        return VerifiedApproval(
            approval_id=fields["approval_id"], key_id=fields["key_id"], alg=fields["alg"],
            subject=fields["subject"], action=fields["action"], resource_digest=fields["resource_digest"],
            nonce=fields["nonce"], issued_at=fields["issued_at"], expires_at=fields["expires_at"],
            payload_sha256=hashlib.sha256(payload).hexdigest(), store_seq=head.seq)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def path_refusal(path, *, nt: bool) -> str | None:
    """Why a store path is refused (a reason of ``STORE_REASONS``), or ``None``; ``nt`` selects Windows rules."""

    if type(path) is not str or not path or len(path) > 4096 or not path.isprintable():
        return "path_invalid"
    if nt:
        if path[:1] in ("\\", "/"):  # the root of the current drive, a UNC share or a device namespace (799-F3)
            return "path_no_drive"
        drive, rest = ntpath.splitdrive(path)
        if len(drive) != 2 or not (drive[0].isascii() and drive[0].isalpha()) or rest[:1] not in ("\\", "/"):
            return "path_not_absolute"
        if ntpath.normpath(path) != path:
            return "path_not_normal"
        for part in rest[1:].split("\\"):
            if not part or part[-1] in ". " or any(char in _NT_BAD for char in part):
                return "path_alias"
            if part.split(".", 1)[0].rstrip(" ").casefold() in _NT_RESERVED:
                return "path_reserved"
        return None
    if path[:1] != "/" or path[:2] == "//":
        return "path_not_absolute"
    if posixpath.normpath(path) != path:
        return "path_not_normal"
    return None


def _is_link(found: os.stat_result) -> bool:
    return stat.S_ISLNK(found.st_mode) or bool(getattr(found, "st_file_attributes", 0) & _REPARSE)


def _lstat_or_none(path: str) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise RevocationStoreRefused("store_unreadable", type(error).__name__) from None


def _screen_file(found: os.stat_result) -> None:
    if _is_link(found):
        raise RevocationStoreRefused("path_linked")
    if not stat.S_ISREG(found.st_mode):
        raise RevocationStoreRefused("path_not_file")
    if found.st_nlink != 1:
        raise RevocationStoreRefused("path_hard_linked")


def _walk_parents(path: str) -> None:
    """Every folder above ``path``, from the root down: present, a folder, and neither a link nor a junction."""

    folders = []
    folder = os.path.dirname(path)
    while True:
        folders.append(folder)
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    for folder in reversed(folders):
        found = _lstat_or_none(folder)
        if found is None:
            raise RevocationStoreRefused("path_missing")
        if _is_link(found):
            raise RevocationStoreRefused("path_linked")
        if not stat.S_ISDIR(found.st_mode):
            raise RevocationStoreRefused("path_invalid")


def _checked_paths(db_path, anchor_path) -> tuple[str, str]:
    paths = []
    for path in (db_path, anchor_path):
        path = os.fspath(path) if isinstance(path, os.PathLike) else path
        problem = path_refusal(path, nt=NATIVE_NT)
        if problem is not None:
            raise RevocationStoreRefused(problem)
        paths.append(path)
    db_key, anchor_key = os.path.normcase(paths[0]), os.path.normcase(paths[1])
    if anchor_key == db_key or anchor_key in {db_key + tail for tail in _SIDECARS}:
        raise RevocationStoreRefused("path_invalid", "the anchor must be a file of its own")
    return paths[0], paths[1]


def _replace(source: str, target: str) -> None:
    """``os.replace``, tried again a few times on a sharing violation (a Windows scanner can hold a new file
    for a moment); any other error, or the last one, is raised."""

    for attempt in range(6):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == 5:
                raise
            time.sleep(0.005 * (attempt + 1))


def _discard(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _sync_directory(path: str) -> None:
    """Make a rename in ``path`` durable where the host lets a folder be synced; elsewhere this is a no-op.

    A host that cannot open a folder (Windows) refuses at ``os.open`` and holds nothing. A descriptor that was
    opened is released whether ``os.fsync`` succeeds or raises, so a failing sync never leaks it.
    """

    try:
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError:
        pass


def _connect(path: str) -> sqlite3.Connection:
    """An existing database, read and written: ``mode=rw`` makes SQLite refuse to create one."""

    uri = pathlib.Path(path).as_uri() + "?mode=rw"
    return sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False, timeout=5.0)


def _apply_pragmas(db: sqlite3.Connection) -> None:
    for name, value, wanted in _PRAGMAS:
        db.execute(f"PRAGMA {name}={value}").fetchall()
        found = db.execute(f"PRAGMA {name}").fetchone()
        if found is None or found[0] != wanted:
            raise RevocationStoreRefused("store_pragma", f"{name} is {found and found[0]!r}")


def _entry_hash(store_id: str, seq: int, epoch: int, kind: str, target: str, revoked_at: str, prev: str) -> str:
    body = canonical_bytes({"epoch": epoch, "kind": kind, "prev": prev, "revoked_at": revoked_at, "seq": seq,
                            "store_id": store_id, "target": target})
    return hashlib.sha256(_CHAIN_TAG + body).hexdigest()


def _entry(store_id: str, seq: int, epoch: int, kind: str, target: str, revoked_at: str,
           prev: str) -> RevocationEntry:
    return RevocationEntry(seq, epoch, kind, target, revoked_at, prev,
                           _entry_hash(store_id, seq, epoch, kind, target, revoked_at, prev))


def _row(entry: RevocationEntry) -> tuple:
    return (entry.seq, entry.epoch, entry.kind, entry.target, entry.revoked_at, entry.prev, entry.hash)


def _build_database(path: str, store_id: str, genesis: RevocationEntry) -> None:
    with open(path, "xb"):
        pass
    db = _connect(path)
    try:
        _apply_pragmas(db)
        db.execute("BEGIN IMMEDIATE")
        for _, _, sql in sorted(_SCHEMA, key=lambda item: ("table", "index", "trigger").index(item[0])):
            db.execute(sql)
        db.execute("INSERT INTO store_meta (name, value) VALUES ('schema_version', ?), ('store_id', ?)",
                   (str(SCHEMA_VERSION), store_id))
        db.execute(_INSERT, _row(genesis))
        db.execute("COMMIT")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    finally:
        db.close()  # now, so the rename that follows meets no open handle (SQLite checkpoints, drops -wal, -shm)
    with open(path, "r+b") as handle:
        os.fsync(handle.fileno())


def _write_anchor_file(path: str, store_id: str, head: StoreHead) -> None:
    data = canonical_bytes({"epoch": head.epoch, "head": head.head, "schema_version": SCHEMA_VERSION,
                            "seq": head.seq, "store_id": store_id})
    temp = f"{path}.tmp-{secrets.token_hex(8)}"
    try:
        with open(temp, "xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace(temp, path)
    except OSError as error:
        _discard(temp)
        raise RevocationStoreRefused("anchor_write_failed", type(error).__name__) from None
    _sync_directory(os.path.dirname(path))


def _read_anchor(path: str) -> dict:
    found = _lstat_or_none(path)
    if found is None:
        raise RevocationStoreRefused("anchor_missing")
    _screen_file(found)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_ANCHOR_BYTES + 1)
    except OSError as error:
        raise RevocationStoreRefused("store_unreadable", type(error).__name__) from None
    try:
        fields = _parse_canonical(raw, MAX_ANCHOR_BYTES)
    except _Malformed as error:
        raise RevocationStoreRefused("anchor_invalid", error.code) from None
    if fields.keys() != _ANCHOR_FIELDS or type(fields["schema_version"]) is not int \
            or fields["schema_version"] != SCHEMA_VERSION or not _count(fields["epoch"]) \
            or not _count(fields["seq"]) or type(fields["head"]) is not str or not _HEX64.fullmatch(fields["head"]) \
            or type(fields["store_id"]) is not str or not _HEX32.fullmatch(fields["store_id"]):
        raise RevocationStoreRefused("anchor_invalid", "shape")
    return fields


class RevocationStore:
    """The revocations, durable and hash chained; build one with ``initialize`` and reach it with ``open``."""

    def __init__(self) -> None:
        raise TypeError("use RevocationStore.initialize or RevocationStore.open")

    @classmethod
    def initialize(cls, db_path, anchor_path, *, clock: Callable[[], datetime] | None = None) -> RevocationStore:
        """A new, empty store at these paths, opened. Refused if any of its files is already there."""

        db_path, anchor_path = _checked_paths(db_path, anchor_path)
        for path in (db_path, anchor_path):
            _walk_parents(path)
        for path in (db_path, anchor_path, *(db_path + tail for tail in _SIDECARS)):
            if _lstat_or_none(path) is not None:
                raise RevocationStoreRefused("store_exists", os.path.basename(path))
        store_id = secrets.token_hex(16)
        genesis = _entry(store_id, 0, 0, "genesis", store_id, _stamp_of(clock or _utc_now), _ZERO_HASH)
        temp = f"{db_path}.init-{secrets.token_hex(8)}"
        try:
            _build_database(temp, store_id, genesis)
            if _lstat_or_none(db_path) is not None:
                raise RevocationStoreRefused("store_exists", os.path.basename(db_path))
            _replace(temp, db_path)
        except BaseException as error:
            for path in (temp, *(temp + tail for tail in _SIDECARS)):
                _discard(path)
            if isinstance(error, (OSError, sqlite3.Error)):
                raise RevocationStoreRefused("write_failed", type(error).__name__) from None
            raise
        _sync_directory(os.path.dirname(db_path))
        _write_anchor_file(anchor_path, store_id, StoreHead(0, 0, genesis.hash))
        return cls.open(db_path, anchor_path, clock=clock)

    @classmethod
    def open(cls, db_path, anchor_path, *, clock: Callable[[], datetime] | None = None,
             min_epoch: int = 0) -> RevocationStore:
        """The store at these paths, its whole chain checked; it is never created here."""

        db_path, anchor_path = _checked_paths(db_path, anchor_path)
        if not _count(min_epoch):
            raise RevocationStoreRefused("epoch_invalid")
        if clock is not None and not callable(clock):
            raise RevocationStoreRefused("clock_invalid")
        store = cls.__new__(cls)
        store._db = None
        store._identity = None
        store._lock = threading.Lock()
        store._db_path = db_path
        store._anchor_path = anchor_path
        store._sidecars = tuple(db_path + tail for tail in _SIDECARS)
        store._clock = clock or _utc_now
        store._failed = None
        store._full_walks = 0
        store._quick_checks = 0
        try:
            store._open(min_epoch)
        except BaseException:
            store._release()
            raise
        return store

    def __enter__(self) -> RevocationStore:
        return self

    def __exit__(self, *exc_info) -> None:
        self.shutdown()

    def _walk_all(self) -> tuple:
        self._full_walks += 1
        for path in (self._db_path, self._anchor_path):
            _walk_parents(path)
        return _lstat_or_none(self._db_path), _lstat_or_none(self._anchor_path)

    def _open(self, min_epoch: int) -> None:
        db_stat, anchor_stat = self._walk_all()
        if anchor_stat is None and db_stat is None:
            raise RevocationStoreRefused("store_absent")
        if anchor_stat is None:
            raise RevocationStoreRefused("anchor_missing")
        if db_stat is None:
            raise RevocationStoreRefused("store_missing")
        for found in (db_stat, anchor_stat, *(_lstat_or_none(path) for path in self._sidecars)):
            if found is not None:
                _screen_file(found)
        with _OPEN_LOCK:  # a second open in this process is refused before it connects or meets the WAL locks
            if db_stat is not None and _OPEN_STORES.get((db_stat.st_dev, db_stat.st_ino)) is not None:
                raise RevocationStoreRefused("store_busy", "this process has the store open")
        try:
            self._db = _connect(self._db_path)
            _apply_pragmas(self._db)
        except sqlite3.Error as error:
            raise RevocationStoreRefused("store_unreadable", type(error).__name__) from None
        found = _lstat_or_none(self._db_path)
        if found is None:
            raise RevocationStoreRefused("store_missing")
        identity = (found.st_dev, found.st_ino)
        if identity != (db_stat.st_dev, db_stat.st_ino):
            raise RevocationStoreRefused("store_replaced")
        with _OPEN_LOCK:
            if _OPEN_STORES.get(identity) is not None:
                raise RevocationStoreRefused("store_busy", "this process has the store open")
            _OPEN_STORES[identity] = self
            self._identity = identity
        try:
            self._check_shape()
            self._load_all()
        except sqlite3.Error as error:
            raise RevocationStoreRefused("store_unreadable", type(error).__name__) from None
        anchor = _read_anchor(self._anchor_path)
        if anchor["store_id"] != self._store_id:
            raise RevocationStoreRefused("anchor_mismatch", "the anchor names another store")
        if anchor["seq"] > self._head.seq:
            raise RevocationStoreRefused("store_rolled_back", "the database is behind its anchor")
        link = self._chain[anchor["seq"]] if anchor["seq"] < len(self._chain) else None
        if link != (anchor["epoch"], anchor["head"]):
            raise RevocationStoreRefused("chain_mismatch", "the anchor's head is not on the chain")
        if self._head.epoch < min_epoch:
            raise RevocationStoreRefused("epoch_rolled_back")
        if anchor["seq"] < self._head.seq:
            self._advance_anchor()

    def _check_shape(self) -> None:
        """The exact schema (its append-only triggers included) and SQLite's quick check; at open and in audit."""

        if set(self._db.execute("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL")) != _SCHEMA:
            raise RevocationStoreRefused("store_schema")
        if self._db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RevocationStoreRefused("store_integrity")

    def _load_all(self) -> None:
        meta = dict(self._db.execute("SELECT name, value FROM store_meta"))
        if meta.keys() != {"schema_version", "store_id"} or meta["schema_version"] != str(SCHEMA_VERSION) \
                or not _HEX32.fullmatch(meta["store_id"]):
            raise RevocationStoreRefused("store_schema", "store_meta")
        self._store_id = meta["store_id"]
        rows = self._db.execute(_ROWS_FROM, (0,)).fetchall()
        if not rows or tuple(rows[0][:6]) != (0, 0, "genesis", self._store_id, rows[0][4], _ZERO_HASH) \
                or _stamp_seconds(rows[0][4]) is None \
                or _entry_hash(self._store_id, *rows[0][:6]) != rows[0][6]:
            raise RevocationStoreRefused("chain_broken", "genesis")
        self._head = StoreHead(0, 0, rows[0][6])
        self._chain = [(0, rows[0][6])]
        self._index = {}
        self._admit_rows(rows[1:])

    def _refuse(self, reason: str, detail: str = ""):
        self._failed = reason
        raise RevocationStoreRefused(reason, detail)

    def _admit_rows(self, rows: list) -> None:
        epoch, seq, prev = self._head.epoch, self._head.seq, self._head.head
        fresh: dict = {}
        links = []
        for row in rows:
            entry = self._checked_entry(tuple(row), epoch, seq, prev, fresh)
            if entry.kind != "epoch":
                fresh[(entry.kind, entry.target)] = entry
            links.append((entry.epoch, entry.hash))
            epoch, seq, prev = entry.epoch, entry.seq, entry.hash
        self._index.update(fresh)
        self._chain.extend(links)
        self._head = StoreHead(epoch, seq, prev)

    def _checked_entry(self, row: tuple, epoch: int, seq: int, prev: str, fresh: dict) -> RevocationEntry:
        if len(row) != 7 or not (_count(row[0]) and _count(row[1])) or not all(type(v) is str for v in row[2:]):
            self._refuse("chain_broken", "row shape")
        r_seq, r_epoch, kind, target, revoked_at, r_prev, r_hash = row
        if kind == "epoch":
            fits = r_epoch == epoch + 1 and target == str(r_epoch)
        elif kind in ("approval", "key"):
            fits = r_epoch == epoch and _ID.fullmatch(target) is not None \
                and (kind, target) not in self._index and (kind, target) not in fresh
        else:
            fits = False
        if not fits or r_seq != seq + 1 or r_prev != prev or _stamp_seconds(revoked_at) is None:
            self._refuse("chain_broken", f"entry {r_seq}")
        if _entry_hash(self._store_id, r_seq, r_epoch, kind, target, revoked_at, r_prev) != r_hash:
            self._refuse("chain_broken", f"hash of entry {r_seq}")
        return RevocationEntry(*row)

    def _quick_check(self) -> None:
        """The check each call makes after open (799-F1): four lstat calls, no walk of the folders above."""

        self._quick_checks += 1
        found = _lstat_or_none(self._db_path)
        if found is None:
            self._refuse("store_missing")
        if (found.st_dev, found.st_ino) != self._identity:
            self._refuse("store_replaced")
        _screen_file(found)
        found = _lstat_or_none(self._anchor_path)
        if found is None:
            self._refuse("anchor_missing")
        _screen_file(found)
        for path in self._sidecars[:2]:
            found = _lstat_or_none(path)
            if found is not None:
                _screen_file(found)

    def _ready(self) -> None:
        if self._db is None:
            raise RevocationStoreRefused("store_shut_down")
        if self._failed is not None:
            raise RevocationStoreRefused(self._failed, "refused earlier")
        try:
            self._quick_check()
        except RevocationStoreRefused as error:
            self._refuse(error.reason)

    def _sync(self) -> None:
        """Take the entries other writers appended; refuse a store that went backwards or was rewritten."""

        try:
            rows = self._db.execute(_ROWS_FROM, (self._head.seq,)).fetchall()
        except sqlite3.Error as error:
            raise RevocationStoreRefused("store_unreadable", type(error).__name__) from None
        if not rows:
            self._refuse("store_rolled_back", "the head entry is gone")
        if rows[0][0] != self._head.seq or rows[0][6] != self._head.head:
            self._refuse("chain_mismatch", "the head entry changed")
        if len(rows) > 1:
            self._admit_rows(rows[1:])

    def _begin(self) -> None:
        try:
            self._db.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as error:
            raise RevocationStoreRefused("store_busy", type(error).__name__) from None

    def _rollback(self) -> None:
        if self._db is not None and self._db.in_transaction:
            try:
                self._db.execute("ROLLBACK")
            except sqlite3.Error:
                pass

    def _advance_anchor(self) -> None:
        """Move the anchor up to the database's head, under the database's write lock."""

        self._begin()
        try:
            self._sync()
            anchor = _read_anchor(self._anchor_path)
            if anchor["store_id"] != self._store_id:
                self._refuse("anchor_mismatch")
            if anchor["seq"] > self._head.seq:
                self._refuse("store_rolled_back", "the database is behind its anchor")
            if self._chain[anchor["seq"]] != (anchor["epoch"], anchor["head"]):
                self._refuse("chain_mismatch", "the anchor's head is not on the chain")
            if anchor["seq"] < self._head.seq:
                _write_anchor_file(self._anchor_path, self._store_id, self._head)
            self._db.execute("COMMIT")
        except sqlite3.Error as error:
            self._rollback()
            raise RevocationStoreRefused("store_unreadable", type(error).__name__) from None
        except BaseException:
            self._rollback()
            raise

    def _append(self, kind: str, target: str | None) -> RevocationEntry:
        with self._lock:
            self._ready()
            self._begin()
            try:
                self._sync()
                head = self._head
                if kind == "epoch":
                    entry = _entry(self._store_id, head.seq + 1, head.epoch + 1, kind, str(head.epoch + 1),
                                   _stamp_of(self._clock), head.head)
                    existing = None
                else:
                    existing = self._index.get((kind, target))
                    entry = existing or _entry(self._store_id, head.seq + 1, head.epoch, kind, target,
                                               _stamp_of(self._clock), head.head)
                if existing is None:
                    self._db.execute(_INSERT, _row(entry))
                self._db.execute("COMMIT")
            except sqlite3.Error as error:
                self._rollback()
                raise RevocationStoreRefused("write_failed", type(error).__name__) from None
            except BaseException:
                self._rollback()
                raise
            if existing is not None:
                return existing
            self._admit_rows([_row(entry)])
            self._advance_anchor()
            return entry

    def revoke_approval(self, approval_id: str) -> RevocationEntry:
        """Revoke one approval for good; revoking it again returns the first entry."""

        if type(approval_id) is not str or not _ID.fullmatch(approval_id):
            raise RevocationStoreRefused("target_invalid")
        return self._append("approval", approval_id)

    def revoke_key(self, key_id: str) -> RevocationEntry:
        """Revoke one key for good: no approval it signed is honoured again."""

        if type(key_id) is not str or not _ID.fullmatch(key_id):
            raise RevocationStoreRefused("target_invalid")
        return self._append("key", key_id)

    def advance_epoch(self) -> RevocationEntry:
        """Raise the epoch by one; a reader may pin it (``min_epoch``) so an older copy is refused."""

        return self._append("epoch", None)

    def status(self, key_id: str, approval_id: str) -> tuple[bool, bool, StoreHead]:
        """(key revoked, approval revoked, head) as of now, after the store showed itself current."""

        with self._lock:
            self._ready()
            self._sync()
            return ("key", key_id) in self._index, ("approval", approval_id) in self._index, self._head

    def head(self) -> StoreHead:
        with self._lock:
            self._ready()
            self._sync()
            return self._head

    def audit(self) -> StoreHead:
        """Repeat the checks of open: the schema and its triggers, SQLite's quick check, the whole chain from
        genesis, and the anchor (its store, and a head that lies on the chain). Any refusal is latched."""

        with self._lock:
            self._ready()
            try:
                self._audit()
            except RevocationStoreRefused as error:
                self._failed = error.reason
                raise
            return self._head

    def _audit(self) -> None:
        held = list(self._chain)
        anchor = _read_anchor(self._anchor_path)  # first: the database never falls behind an anchor read before it
        try:
            self._check_shape()
            self._load_all()
        except sqlite3.Error as error:
            raise RevocationStoreRefused("store_unreadable", type(error).__name__) from None
        if self._chain[:len(held)] != held:
            raise RevocationStoreRefused("chain_mismatch", "an entry this store held changed")
        if anchor["store_id"] != self._store_id:
            raise RevocationStoreRefused("anchor_mismatch", "the anchor names another store")
        reached = self._chain[anchor["seq"]] if anchor["seq"] < len(self._chain) else None
        if reached is None:
            raise RevocationStoreRefused("store_rolled_back", "the database is behind its anchor")
        if reached != (anchor["epoch"], anchor["head"]):
            raise RevocationStoreRefused("chain_mismatch", "the anchor's head is not on the chain")

    def path_checks(self) -> tuple[int, int]:
        """(full folder walks, per-call lstat checks) this object has made; the walk happens once, at open."""

        with self._lock:
            return self._full_walks, self._quick_checks

    def shutdown(self) -> None:
        """Release the database; later calls are ``store_shut_down``. Calling it again does nothing."""

        with self._lock:
            self._release()

    def _release(self) -> None:
        db, self._db = self._db, None
        try:
            if db is not None:
                try:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                finally:
                    db.close()  # even while something else still holds a reference to the connection
        finally:
            if self._identity is not None:
                with _OPEN_LOCK:
                    if _OPEN_STORES.get(self._identity) is self:
                        del _OPEN_STORES[self._identity]
                self._identity = None


def _stamp_of(clock: Callable[[], datetime]) -> str:
    try:
        seconds = _aware_seconds(clock())
    except Exception:  # noqa: BLE001  a clock that raises tells no time: refused
        seconds = None
    if seconds is None:
        raise RevocationStoreRefused("clock_invalid")
    return _format_seconds(seconds)
