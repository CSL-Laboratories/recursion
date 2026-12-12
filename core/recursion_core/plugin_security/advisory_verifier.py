"""Offline signed advisory_manifest.v1 verifier (OD28/R2) and UNCERTAIN_IN_FLIGHT crash-hold ledger.

Zero network imports (offline-first, D48 compliant) and zero direct ``cryptography`` imports (uses
``plugin_security.signing.verify`` behind the D43 lazy backend seam). Implements the two-clock rule of
RPrompt658 / f38-08: cryptographic validity is evaluated first (immediate ``INDETERMINATE`` on any bad
signature, unknown/revoked signer, rollback, equivocation or expired envelope), and only a valid envelope
enters the pricing freshness machine (``FRESH`` 10000 bps -> 7d ``WARN_BUFFERED`` 12500 bps -> 30d
``STALE_BLOCKED``).
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import re
import sqlite3
import struct
import threading
from dataclasses import dataclass
from types import MappingProxyType

from .canonical import canonical
from .errors import Refused
from .signing import key_id, parse_public_key, verify

__all__ = [
    "ADVISORY_DOMAIN_PREFIX",
    "ADVISORY_SCHEMA_VERSION",
    "BUFFER_FRESH_BPS",
    "BUFFER_WARN_BPS",
    "COMPILED_IN_ADVISORY_BASELINE",
    "HOLD_STATUSES",
    "MAX_SAFE_INT",
    "STALE_BLOCK_DAYS",
    "WARN_BEFORE_DAYS",
    "AdvisoryVerdict",
    "UncertainHoldStore",
    "advisory_payload_bytes",
    "parse_utc_ms",
    "reserve_estimate_micros",
    "verify_advisory_manifest",
]

ADVISORY_SCHEMA_VERSION = "advisory_manifest.v1"
ADVISORY_DOMAIN_PREFIX = b"recursion/advisory-manifest/v1\n"
MAX_SAFE_INT = 9007199254740991
DAY_MS = 86_400_000
WARN_BEFORE_DAYS = 7
STALE_BLOCK_DAYS = 30
BUFFER_FRESH_BPS = 10000
BUFFER_WARN_BPS = 12500

_INSTANT_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])\.([0-9]{3})Z$"
)
_KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_EPOCH_ORDINAL = datetime.date(1970, 1, 1).toordinal()

_MANIFEST_FIELDS = frozenset({
    "schema_version",
    "manifest_sequence",
    "published_at_utc",
    "effective_until_utc",
    "envelope_expires_at_utc",
    "signing_key_id",
    "payload_sha256_hex",
    "signature_hex",
    "revoked_key_ids",
    "models",
})

_MODEL_FIELDS = frozenset({
    "provider_id",
    "model_id",
    "input_usd_per_mtok_micros",
    "output_usd_per_mtok_micros",
    "cache_read_usd_per_mtok_micros",
    "cache_write_usd_per_mtok_micros",
    "long_context_threshold_tokens",
    "long_context_multiplier_bps",
    "tool_call_surcharge_micros",
})

HOLD_STATUSES = (
    "RESERVED",
    "SETTLED",
    "DEFINITELY_NOT_SENT",
    "UNCERTAIN_IN_FLIGHT",
    "RECONCILED_NOT_BILLED",
    "RELEASED",
)

# Compiled-in baseline structure (floor sequence 0; unsigned sentinel until signed release key publishes).
COMPILED_IN_ADVISORY_BASELINE = MappingProxyType({
    "schema_version": ADVISORY_SCHEMA_VERSION,
    "manifest_sequence": 0,
    "published_at_utc": "2026-12-10T00:00:00.000Z",
    "effective_until_utc": "2027-01-10T00:00:00.000Z",
    "envelope_expires_at_utc": "2027-06-10T00:00:00.000Z",
    "revoked_key_ids": (),
    "models": (
        MappingProxyType({
            "provider_id": "baseline",
            "model_id": "compiled-in-reference",
            "input_usd_per_mtok_micros": 3000000,
            "output_usd_per_mtok_micros": 15000000,
            "cache_read_usd_per_mtok_micros": 300000,
            "cache_write_usd_per_mtok_micros": 3750000,
            "long_context_threshold_tokens": 200000,
            "long_context_multiplier_bps": 20000,
            "tool_call_surcharge_micros": 0,
        }),
    ),
})


@dataclass(frozen=True)
class AdvisoryVerdict:
    state: str
    crypto_valid: bool
    metered_allowed: bool
    buffer_multiplier_bps: int | None
    diagnostic: str
    manifest_sequence: int | None = None
    payload_sha256_hex: str | None = None
    revoked_key_ids: tuple[str, ...] = ()


def _require_safe_int(value: object, name: str, *, low: int = 0, high: int = MAX_SAFE_INT) -> int:
    if type(value) is not int:
        raise Refused("invalid_integer", f"{name} must be an exact int (not bool or float)")
    if value < low or value > high:
        raise Refused("integer_out_of_range", f"{name} outside [{low}, {high}]")
    return value


def parse_utc_ms(timestamp: object) -> int:
    """Parse a strict 24-char RFC 3339 millisecond UTC timestamp into epoch milliseconds."""
    if type(timestamp) is not str or len(timestamp) != 24:
        raise Refused("invalid_timestamp", "timestamp must be 24-char YYYY-MM-DDTHH:MM:SS.mmmZ")
    match = _INSTANT_RE.match(timestamp)
    if match is None:
        raise Refused("invalid_timestamp", "timestamp syntax invalid")
    year, month, day, hour, minute, second, milli = (int(g) for g in match.groups())
    try:
        days = datetime.date(year, month, day).toordinal() - _EPOCH_ORDINAL
    except ValueError:
        raise Refused("invalid_timestamp", "calendar date does not exist") from None
    return (((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + milli


def _validate_model_row(row: object) -> dict:
    if type(row) is not dict or set(row) != _MODEL_FIELDS:
        raise Refused("invalid_advisory_model", "model row field set mismatch")
    for key, limit in (("provider_id", 128), ("model_id", 256)):
        val = row[key]
        if type(val) is not str or not (1 <= len(val) <= limit):
            raise Refused("invalid_advisory_model", f"bad {key}")
    out = {"provider_id": row["provider_id"], "model_id": row["model_id"]}
    for key in (
        "input_usd_per_mtok_micros",
        "output_usd_per_mtok_micros",
        "cache_read_usd_per_mtok_micros",
        "cache_write_usd_per_mtok_micros",
        "long_context_threshold_tokens",
        "tool_call_surcharge_micros",
    ):
        out[key] = _require_safe_int(row[key], key, low=0, high=MAX_SAFE_INT)
    out["long_context_multiplier_bps"] = _require_safe_int(
        row["long_context_multiplier_bps"], "long_context_multiplier_bps", low=10000, high=1000000
    )
    return out


def advisory_payload_bytes(manifest: dict) -> bytes:
    """Canonical ``csl-cj/v0`` bytes of the signed payload fields of ``advisory_manifest.v1``."""
    payload = {
        "schema_version": manifest["schema_version"],
        "manifest_sequence": manifest["manifest_sequence"],
        "published_at_utc": manifest["published_at_utc"],
        "effective_until_utc": manifest["effective_until_utc"],
        "envelope_expires_at_utc": manifest["envelope_expires_at_utc"],
        "signing_key_id": manifest["signing_key_id"],
        "revoked_key_ids": list(manifest["revoked_key_ids"]),
        "models": list(manifest["models"]),
    }
    return canonical(payload)


def _indeterminate(diagnostic: str = "MANUAL_ONLY_NEVER_AUTOFIX") -> AdvisoryVerdict:
    return AdvisoryVerdict(
        state="INDETERMINATE",
        crypto_valid=False,
        metered_allowed=False,
        buffer_multiplier_bps=None,
        diagnostic=diagnostic,
    )


def verify_advisory_manifest(
    manifest: object,
    *,
    trusted_signing_keys: dict[str, str],
    now_ms: int,
    revoked_signing_key_ids: frozenset[str] = frozenset(),
    min_sequence: int = 0,
    last_sequence: int | None = None,
    last_payload_sha256_hex: str | None = None,
) -> AdvisoryVerdict:
    """Two-clock offline verifier for signed ``advisory_manifest.v1`` (OD28/R2).

    Clock 1 (cryptographic validity) always runs first: invalid structure, unknown/revoked signer,
    digest mismatch, bad Ed25519 signature, sequence rollback, equivocation, or elapsed
    ``envelope_expires_at_utc`` returns ``INDETERMINATE`` immediately (never rescued by 30d grace).
    Clock 2 (pricing freshness) runs only on a cryptographically valid envelope.
    """
    _require_safe_int(now_ms, "now_ms", low=0, high=MAX_SAFE_INT)
    _require_safe_int(min_sequence, "min_sequence", low=0, high=MAX_SAFE_INT)
    if type(manifest) is not dict or set(manifest) != _MANIFEST_FIELDS:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    if manifest["schema_version"] != ADVISORY_SCHEMA_VERSION:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    try:
        seq = _require_safe_int(manifest["manifest_sequence"], "manifest_sequence")
        parse_utc_ms(manifest["published_at_utc"])
        effective_ms = parse_utc_ms(manifest["effective_until_utc"])
        envelope_exp_ms = parse_utc_ms(manifest["envelope_expires_at_utc"])
    except Refused:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    kid = manifest["signing_key_id"]
    claimed_digest = manifest["payload_sha256_hex"]
    sig_hex = manifest["signature_hex"]
    if (type(kid) is not str or not _KEY_ID_RE.fullmatch(kid)
            or type(claimed_digest) is not str or not _HEX64_RE.fullmatch(claimed_digest)
            or type(sig_hex) is not str or not _HEX128_RE.fullmatch(sig_hex)):
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    revoked_list = manifest["revoked_key_ids"]
    if type(revoked_list) is not list or len(revoked_list) > 4096:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    if any(type(x) is not str or not _KEY_ID_RE.fullmatch(x) for x in revoked_list):
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    if len(set(revoked_list)) != len(revoked_list):
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    models = manifest["models"]
    if type(models) is not list or not (1 <= len(models) <= 4096):
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    try:
        for row in models:
            _validate_model_row(row)
    except Refused:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    if kid in revoked_signing_key_ids:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    # Resolve trusted full public key in constant time (F-1 discipline).
    matched_pub: str | None = None
    for pub_hex in trusted_signing_keys.values():
        try:
            pub_kid = key_id(pub_hex)
            raw_pub = parse_public_key(pub_hex)
        except Refused:
            continue
        if hmac.compare_digest(pub_kid.encode("ascii"), kid.encode("ascii")):
            if matched_pub is not None and not hmac.compare_digest(parse_public_key(matched_pub), raw_pub):
                return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
            matched_pub = pub_hex
    if matched_pub is None:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    try:
        raw_payload = advisory_payload_bytes(manifest)
    except Refused:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    actual_digest = hashlib.sha256(raw_payload).hexdigest()
    if not hmac.compare_digest(actual_digest.encode("ascii"), claimed_digest.encode("ascii")):
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    # Verify Ed25519 signature via D43 lazy seam; fail closed if backend unavailable.
    try:
        ok = verify(matched_pub, sig_hex, ADVISORY_DOMAIN_PREFIX + raw_payload)
    except Refused:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    if not ok:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    # Anti-rollback & equivocation guard.
    if seq < min_sequence:
        return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
    if last_sequence is not None:
        if seq < last_sequence:
            return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")
        if (seq == last_sequence and last_payload_sha256_hex is not None
                and not hmac.compare_digest(last_payload_sha256_hex.encode("ascii"), actual_digest.encode("ascii"))):
            return _indeterminate("MANUAL_ONLY_NEVER_AUTOFIX")

    # Clock 1 cryptographic envelope expiration check (no 30d grace!).
    if now_ms > envelope_exp_ms:
        return _indeterminate("ENVELOPE_EXPIRED")

    # Clock 2 pricing freshness state machine (valid envelope only).
    warn_start = effective_ms - WARN_BEFORE_DAYS * DAY_MS
    stale_cutoff = effective_ms + STALE_BLOCK_DAYS * DAY_MS
    revoked_tuple = tuple(revoked_list)
    if now_ms < warn_start:
        return AdvisoryVerdict(
            state="FRESH",
            crypto_valid=True,
            metered_allowed=True,
            buffer_multiplier_bps=BUFFER_FRESH_BPS,
            diagnostic="PRICING_FRESH",
            manifest_sequence=seq,
            payload_sha256_hex=actual_digest,
            revoked_key_ids=revoked_tuple,
        )
    if now_ms <= stale_cutoff:
        diag = "PRICING_EXPIRY_WARNING" if now_ms <= effective_ms else "PRICING_STALE_BUFFERED"
        return AdvisoryVerdict(
            state="WARN_BUFFERED",
            crypto_valid=True,
            metered_allowed=True,
            buffer_multiplier_bps=BUFFER_WARN_BPS,
            diagnostic=diag,
            manifest_sequence=seq,
            payload_sha256_hex=actual_digest,
            revoked_key_ids=revoked_tuple,
        )
    return AdvisoryVerdict(
        state="STALE_BLOCKED",
        crypto_valid=True,
        metered_allowed=False,
        buffer_multiplier_bps=None,
        diagnostic="STALE_BLOCKED",
        manifest_sequence=seq,
        payload_sha256_hex=actual_digest,
        revoked_key_ids=revoked_tuple,
    )


def _ceil_div(num: int, den: int) -> int:
    return (num + den - 1) // den


def reserve_estimate_micros(
    *,
    input_tokens: int,
    output_tokens: int,
    model_row: dict,
    verdict: AdvisoryVerdict,
    route_billing_class: str = "metered_api",
    tool_calls: int = 0,
) -> int:
    """Exact integer micro-dollar pre-dispatch hold (long-context tier applied before buffer)."""
    if route_billing_class not in ("flat_rate_subscription", "metered_api", "byok_metered"):
        raise Refused("invalid_route_billing_class", str(route_billing_class))
    _require_safe_int(input_tokens, "input_tokens")
    _require_safe_int(output_tokens, "output_tokens")
    _require_safe_int(tool_calls, "tool_calls")
    if route_billing_class == "flat_rate_subscription":
        return 0
    if not verdict.crypto_valid or verdict.state == "INDETERMINATE":
        raise Refused("advisory_indeterminate", verdict.diagnostic)
    if not verdict.metered_allowed or verdict.state == "STALE_BLOCKED" or verdict.buffer_multiplier_bps is None:
        raise Refused("advisory_stale_blocked", verdict.diagnostic)
    row = _validate_model_row(model_row)
    base = (
        _ceil_div(input_tokens * row["input_usd_per_mtok_micros"], 1_000_000)
        + _ceil_div(output_tokens * row["output_usd_per_mtok_micros"], 1_000_000)
        + tool_calls * row["tool_call_surcharge_micros"]
    )
    if row["long_context_threshold_tokens"] > 0 and input_tokens > row["long_context_threshold_tokens"]:
        base = _ceil_div(base * row["long_context_multiplier_bps"], 10_000)
    scaled = _ceil_div(base * verdict.buffer_multiplier_bps, 10_000)
    if scaled > MAX_SAFE_INT:
        raise Refused("cap_value_out_of_range", "computed hold exceeds MAX_SAFE_INT")
    return scaled


_GENESIS_HASH = b"\x00" * 32


class UncertainHoldStore:
    """Durable SQLite WAL FULL crash-hold ledger for pre-dispatch reservations and UNCERTAIN_IN_FLIGHT.

    Enforces atomic ``BEGIN IMMEDIATE`` cap checks, retains ``UNCERTAIN_IN_FLIGHT`` holds across
    crashes and restarts without timeout refunds, bans agent self-release of Tier-0 holds, and
    appends a synchronous ``BLOB(32)`` SHA-256 hash chain for every transition.
    """

    def __init__(self, path: str) -> None:
        from recursion_core.events import db as events_db

        # This ledger opens its own WAL file outside EventStore, so it asks the same WAL-reset rule first, through
        # getattr: a build without that rule opens as before, and an SQLite the rule refuses opens nothing.
        wal_refusal = getattr(events_db, "sqlite_wal_refusal", None)
        if callable(wal_refusal):
            refusal_msg = wal_refusal()
            if refusal_msg is not None:
                raise Refused("store_sqlite_wal_bug", str(refusal_msg))
        self._path = path
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        self._db.execute("PRAGMA page_size=4096")
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA recursive_triggers=ON")
        self._db.execute("PRAGMA busy_timeout=30000")
        self._init_schema()

    def _init_schema(self) -> None:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS holds ("
                "  reservation_id TEXT PRIMARY KEY,"
                "  route_billing_class TEXT NOT NULL CHECK(route_billing_class IN "
                "    ('flat_rate_subscription','metered_api','byok_metered')),"
                "  reserved_micros INTEGER NOT NULL CHECK(typeof(reserved_micros)='integer' "
                "    AND reserved_micros >= 0 AND reserved_micros <= 9007199254740991),"
                "  settled_micros INTEGER CHECK(settled_micros IS NULL OR "
                "    (typeof(settled_micros)='integer' AND settled_micros >= 0 "
                "     AND settled_micros <= 9007199254740991)),"
                "  status TEXT NOT NULL CHECK(status IN "
                "    ('RESERVED','SETTLED','DEFINITELY_NOT_SENT','UNCERTAIN_IN_FLIGHT',"
                "     'RECONCILED_NOT_BILLED','RELEASED')),"
                "  created_at_ms INTEGER NOT NULL,"
                "  updated_at_ms INTEGER NOT NULL,"
                "  reconcile_ref TEXT,"
                "  underbound INTEGER NOT NULL DEFAULT 0 CHECK(underbound IN (0, 1))"
                ")"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS hold_audit ("
                "  seq INTEGER PRIMARY KEY AUTOINCREMENT,"
                "  reservation_id TEXT NOT NULL,"
                "  from_status TEXT NOT NULL,"
                "  to_status TEXT NOT NULL,"
                "  amount_micros INTEGER NOT NULL,"
                "  recorded_at_ms INTEGER NOT NULL,"
                "  prev_hash BLOB NOT NULL CHECK(typeof(prev_hash)='blob' AND length(prev_hash)=32),"
                "  entry_hash BLOB NOT NULL CHECK(typeof(entry_hash)='blob' AND length(entry_hash)=32)"
                ")"
            )
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _append_audit(self, reservation_id: str, from_status: str, to_status: str,
                      amount_micros: int, recorded_at_ms: int) -> None:
        row = self._db.execute("SELECT entry_hash FROM hold_audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = _GENESIS_HASH if row is None else row[0]
        body = (
            prev
            + reservation_id.encode("utf-8") + b"\x00"
            + from_status.encode("ascii") + b"\x00"
            + to_status.encode("ascii") + b"\x00"
            + struct.pack(">QQ", amount_micros, recorded_at_ms)
        )
        entry_hash = hashlib.sha256(body).digest()
        self._db.execute(
            "INSERT INTO hold_audit (reservation_id, from_status, to_status, amount_micros, "
            "recorded_at_ms, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (reservation_id, from_status, to_status, amount_micros, recorded_at_ms, prev, entry_hash),
        )

    def reserve(
        self,
        reservation_id: str,
        reserved_micros: int,
        cap_micros: int,
        now_ms: int,
        *,
        route_billing_class: str = "metered_api",
    ) -> dict:
        """Atomically admit and record a pre-dispatch hold inside one ``BEGIN IMMEDIATE`` transaction."""
        if type(reservation_id) is not str or not (1 <= len(reservation_id) <= 128):
            raise Refused("invalid_reservation_id", "reservation_id must be 1..128 chars")
        if route_billing_class not in ("flat_rate_subscription", "metered_api", "byok_metered"):
            raise Refused("invalid_route_billing_class", str(route_billing_class))
        hold = _require_safe_int(reserved_micros, "reserved_micros")
        cap = _require_safe_int(cap_micros, "cap_micros")
        ts = _require_safe_int(now_ms, "now_ms")
        if route_billing_class == "flat_rate_subscription":
            if hold != 0:
                raise Refused("flat_rate_nonzero_hold", "flat-rate subscription routes must reserve 0 micros")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if route_billing_class != "flat_rate_subscription" and cap > 0:
                    row = self._db.execute(
                        "SELECT COALESCE(SUM(CASE WHEN status IN ('RESERVED','UNCERTAIN_IN_FLIGHT') "
                        "THEN reserved_micros WHEN status = 'SETTLED' THEN settled_micros ELSE 0 END), 0) "
                        "FROM holds WHERE route_billing_class != 'flat_rate_subscription'"
                    ).fetchone()
                    committed = int(row[0])
                    if committed + hold > cap:
                        self._db.execute("ROLLBACK")
                        raise Refused("reservation_refused", "cap_exceeded")
                self._db.execute(
                    "INSERT INTO holds (reservation_id, route_billing_class, reserved_micros, settled_micros, "
                    "status, created_at_ms, updated_at_ms, reconcile_ref, underbound) "
                    "VALUES (?, ?, ?, NULL, 'RESERVED', ?, ?, NULL, 0)",
                    (reservation_id, route_billing_class, hold, ts, ts),
                )
                self._append_audit(reservation_id, "NEW", "RESERVED", hold, ts)
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return {"reservation_id": reservation_id, "reserved_micros": hold, "status": "RESERVED"}

    def mark_uncertain_in_flight(self, reservation_id: str, now_ms: int, *, reason: str = "crash_or_timeout") -> dict:
        """Transition ``RESERVED -> UNCERTAIN_IN_FLIGHT`` while retaining 100% of ``reserved_micros``."""
        ts = _require_safe_int(now_ms, "now_ms")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT status, reserved_micros FROM holds WHERE reservation_id = ?", (reservation_id,)
                ).fetchone()
                if row is None or row[0] != "RESERVED":
                    self._db.execute("ROLLBACK")
                    raise Refused("invalid_hold_transition", f"cannot mark {reservation_id} uncertain from {row}")
                self._db.execute(
                    "UPDATE holds SET status = 'UNCERTAIN_IN_FLIGHT', updated_at_ms = ?, reconcile_ref = ? "
                    "WHERE reservation_id = ?",
                    (ts, reason[:128], reservation_id),
                )
                self._append_audit(reservation_id, "RESERVED", "UNCERTAIN_IN_FLIGHT", int(row[1]), ts)
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return {"reservation_id": reservation_id, "retained_micros": int(row[1]), "status": "UNCERTAIN_IN_FLIGHT"}

    def reconcile_on_startup(self, now_ms: int) -> list[str]:
        """Crash recovery: promote every surviving ``RESERVED`` hold to ``UNCERTAIN_IN_FLIGHT``."""
        ts = _require_safe_int(now_ms, "now_ms")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                rows = self._db.execute(
                    "SELECT reservation_id, reserved_micros FROM holds "
                    "WHERE status = 'RESERVED' ORDER BY reservation_id"
                ).fetchall()
                promoted: list[str] = []
                for rid, micros in rows:
                    self._db.execute(
                        "UPDATE holds SET status = 'UNCERTAIN_IN_FLIGHT', updated_at_ms = ?, "
                        "reconcile_ref = 'startup_crash_recovery' WHERE reservation_id = ?",
                        (ts, rid),
                    )
                    self._append_audit(rid, "RESERVED", "UNCERTAIN_IN_FLIGHT", int(micros), ts)
                    promoted.append(rid)
                self._db.execute("COMMIT")
                return promoted
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def settle(self, reservation_id: str, actual_micros: int, now_ms: int) -> dict:
        """Settle a ``RESERVED`` or ``UNCERTAIN_IN_FLIGHT`` hold to its authoritative billed amount."""
        actual = _require_safe_int(actual_micros, "actual_micros")
        ts = _require_safe_int(now_ms, "now_ms")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT status, reserved_micros FROM holds WHERE reservation_id = ?", (reservation_id,)
                ).fetchone()
                if row is None or row[0] not in ("RESERVED", "UNCERTAIN_IN_FLIGHT"):
                    self._db.execute("ROLLBACK")
                    raise Refused("invalid_hold_transition", f"cannot settle {reservation_id}")
                prev_status, reserved = row[0], int(row[1])
                underbound = 1 if actual > reserved else 0
                self._db.execute(
                    "UPDATE holds SET status = 'SETTLED', settled_micros = ?, updated_at_ms = ?, underbound = ? "
                    "WHERE reservation_id = ?",
                    (actual, ts, underbound, reservation_id),
                )
                self._append_audit(reservation_id, prev_status, "SETTLED", actual, ts)
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return {
            "reservation_id": reservation_id,
            "settled_micros": actual,
            "status": "SETTLED",
            "underbound": bool(underbound),
        }

    def release_definitely_not_sent(self, reservation_id: str, now_ms: int) -> dict:
        """Release a ``RESERVED`` hold that provably never left the host (never valid for UNCERTAIN_IN_FLIGHT)."""
        ts = _require_safe_int(now_ms, "now_ms")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT status, reserved_micros FROM holds WHERE reservation_id = ?", (reservation_id,)
                ).fetchone()
                if row is None or row[0] != "RESERVED":
                    self._db.execute("ROLLBACK")
                    raise Refused("invalid_hold_transition", "only RESERVED holds may release as definitely not sent")
                self._db.execute(
                    "UPDATE holds SET status = 'RELEASED', updated_at_ms = ?, reconcile_ref = 'definitely_not_sent' "
                    "WHERE reservation_id = ?",
                    (ts, reservation_id),
                )
                self._append_audit(reservation_id, "RESERVED", "DEFINITELY_NOT_SENT", int(row[1]), ts)
                self._append_audit(reservation_id, "DEFINITELY_NOT_SENT", "RELEASED", 0, ts)
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return {"reservation_id": reservation_id, "status": "RELEASED"}

    def reconcile_not_billed(
        self,
        reservation_id: str,
        now_ms: int,
        *,
        authority_ref: str,
        principal_kind: str,
    ) -> dict:
        """Authoritative human/operator release of an ``UNCERTAIN_IN_FLIGHT`` hold (agents refused)."""
        if principal_kind != "human_operator":
            raise Refused("tier0_billing_policy_immutable_to_agent", "only human_operator may clear uncertain holds")
        if type(authority_ref) is not str or not authority_ref.strip() or len(authority_ref) > 256:
            raise Refused("invalid_authority_ref", "authority_ref must be non-empty")
        ts = _require_safe_int(now_ms, "now_ms")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT status, reserved_micros FROM holds WHERE reservation_id = ?", (reservation_id,)
                ).fetchone()
                if row is None or row[0] != "UNCERTAIN_IN_FLIGHT":
                    self._db.execute("ROLLBACK")
                    raise Refused("invalid_hold_transition", "hold is not UNCERTAIN_IN_FLIGHT")
                self._db.execute(
                    "UPDATE holds SET status = 'RELEASED', updated_at_ms = ?, reconcile_ref = ? "
                    "WHERE reservation_id = ?",
                    (ts, authority_ref.strip(), reservation_id),
                )
                self._append_audit(reservation_id, "UNCERTAIN_IN_FLIGHT", "RECONCILED_NOT_BILLED", int(row[1]), ts)
                self._append_audit(reservation_id, "RECONCILED_NOT_BILLED", "RELEASED", 0, ts)
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return {"authority_ref": authority_ref.strip(), "reservation_id": reservation_id, "status": "RELEASED"}

    def active_held_micros(self) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(SUM(reserved_micros), 0) FROM holds "
                "WHERE status IN ('RESERVED', 'UNCERTAIN_IN_FLIGHT')"
            ).fetchone()
            return int(row[0])

    def verify_audit_chain(self) -> bool:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, reservation_id, from_status, to_status, amount_micros, "
                "recorded_at_ms, prev_hash, entry_hash FROM hold_audit ORDER BY seq ASC"
            ).fetchall()
        expected_prev = _GENESIS_HASH
        for _, rid, fr, to, amt, ts, prev_h, ent_h in rows:
            if not hmac.compare_digest(prev_h, expected_prev):
                return False
            body = (
                prev_h
                + rid.encode("utf-8") + b"\x00"
                + fr.encode("ascii") + b"\x00"
                + to.encode("ascii") + b"\x00"
                + struct.pack(">QQ", amt, ts)
            )
            if not hmac.compare_digest(hashlib.sha256(body).digest(), ent_h):
                return False
            expected_prev = ent_h
        return True
