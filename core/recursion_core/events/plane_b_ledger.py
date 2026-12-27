"""Append-only local DSSE log with a FULL-synchronous SQLite index and offline seals."""
from __future__ import annotations

import base64
from contextlib import suppress
from dataclasses import dataclass
import enum
import errno
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Mapping, Sequence

from recursion_core.events.db import sqlite_wal_affected
from recursion_core.plugin_security import signing

E_PLANE_B_SQLITE_WAL_AFFECTED = "E_PLANE_B_SQLITE_WAL_AFFECTED"
E_PLANE_B_IMMUTABLE = "E_PLANE_B_IMMUTABLE"
E_PLANE_B_THRESHOLD = "E_PLANE_B_THRESHOLD"
E_PLANE_B_SEQ = "E_PLANE_B_SEQ"
E_LEDGER_SEQ = "E_LEDGER_SEQ"
E_PLANE_B_TRUNCATED = "E_PLANE_B_TRUNCATED"
E_LEDGER_SEAL_BROKEN = "E_LEDGER_SEAL_BROKEN"
E_DIO_TAINTED_EIO = "E_DIO_TAINTED_EIO"
E_PLANE_B_OVERSIZE = "E_PLANE_B_OVERSIZE"
TAINT_ERRNOS = frozenset({errno.EIO, errno.ENOSPC, errno.EDQUOT})
TAINT_WINERRORS = frozenset({1117})
_SQLITE_TAINT_CODES = frozenset({10, 13, 22})  # IOERR, FULL, NOLFS
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
SCAI_PREDICATE_TYPE = "https://in-toto.io/attestation/scai/attribute-report/v0.3"
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
NONHUMAN_PRINCIPAL_RE = re.compile(r"^(?:agent|host):[a-z0-9][a-z0-9._-]{0,63}$")
_ZERO = bytes(32)
_ENTRY_KEYS = {"kind", "seq", "prev_sha256", "created_ms", "dsse"}
_SEAL_KEYS = {"kind", "seal_seq", "first_seq", "last_seq", "line_count", "lines_sha256", "bundle_v03"}
_BUNDLE_KEYS = {"mediaType", "verificationMaterial", "dsseEnvelope"}
_SCHEMA = """
PRAGMA page_size = 4096; PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS pb_entry(
    seq INTEGER PRIMARY KEY CHECK (seq >= 1),
    prev_sha256 BLOB NOT NULL CHECK (length(prev_sha256) = 32),
    entry_sha256 BLOB NOT NULL UNIQUE CHECK (length(entry_sha256) = 32),
    dsse_envelope BLOB NOT NULL CHECK (length(dsse_envelope) <= 262144),
    payload_type TEXT NOT NULL CHECK (payload_type = 'application/vnd.in-toto+json'),
    principal_a TEXT NOT NULL CHECK (principal_a GLOB 'agent:*' OR principal_a GLOB 'host:*'),
    principal_b TEXT NOT NULL CHECK (principal_b GLOB 'agent:*' OR principal_b GLOB 'host:*'),
    created_ms INTEGER NOT NULL, CHECK (principal_a <> principal_b)
) STRICT;
CREATE TABLE IF NOT EXISTS pb_seal(
    seal_seq INTEGER PRIMARY KEY CHECK (seal_seq >= 1),
    first_seq INTEGER NOT NULL, last_seq INTEGER NOT NULL CHECK (last_seq >= first_seq),
    line_count INTEGER NOT NULL CHECK (line_count = last_seq - first_seq + 1),
    lines_sha256 BLOB NOT NULL CHECK (length(lines_sha256) = 32),
    scai_envelope BLOB NOT NULL, bundle_v03 BLOB NOT NULL
) STRICT;
"""


class PlaneBError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


class _EnvelopeShapeError(PlaneBError):
    def __init__(self, detail):
        super().__init__(E_PLANE_B_THRESHOLD, detail)


class DioState(enum.Enum):
    CLEAN = "CLEAN"
    TAINTED_EIO = "TAINTED_EIO"


class TaintLatch:
    def __init__(self):
        self._lock, self._sync, self._state = threading.Lock(), threading.Lock(), DioState.CLEAN

    @property
    def state(self) -> DioState:
        with self._lock:
            return self._state

    def check_writable(self) -> None:
        if self.state is DioState.TAINTED_EIO:
            raise PlaneBError(E_DIO_TAINTED_EIO)

    def taint(self, err: BaseException) -> None:
        with self._lock:
            self._state = DioState.TAINTED_EIO

    def __enter__(self):
        self.check_writable()

    def __exit__(self, kind, err, tb):
        if isinstance(err, (OSError, sqlite3.Error)):
            _check_io(err, self)


def _check_io(err: OSError | sqlite3.Error, latch: TaintLatch) -> None:
    if isinstance(err, sqlite3.Error):
        code = getattr(err, "sqlite_errorcode", None)
        terminal = (type(code) is int and (code & 0xFF) in _SQLITE_TAINT_CODES
                    or any(p in str(err).lower() for p in ("database or disk is full", "disk i/o error")))
    else:
        terminal = err.errno in TAINT_ERRNOS or getattr(err, "winerror", None) in TAINT_WINERRORS
    if terminal:
        latch.taint(err)
        raise PlaneBError(E_DIO_TAINTED_EIO) from err


def _log_grew(fd: int, size: int) -> bool:
    """Whether the log now holds bytes past ``size``; an fstat that fails counts as grown (fail closed)."""
    try:
        return os.fstat(fd).st_size != size
    except OSError:
        return True


def fsync_or_taint(fd: int, *, latch: TaintLatch) -> None:
    with latch._sync, latch:
        try:
            os.fsync(fd)
        except OSError as err:
            # Windows C runtime _commit reports FlushFileBuffers failures as EBADF (winerror=None),
            # and Linux ext4 aborts report EROFS; any fsync failure leaves durability unproven.
            latch.taint(err)
            raise PlaneBError(E_DIO_TAINTED_EIO) from err


def dsse_pae(payload_type: str | bytes, body: bytes) -> bytes:
    pt = payload_type.encode("utf-8") if isinstance(payload_type, str) else payload_type
    return b" ".join((b"DSSEv1", str(len(pt)).encode("ascii"), pt, str(len(body)).encode("ascii"), body))


def generate_ed25519_keypair() -> tuple[object, str]:
    cls, serialization = signing.signing_backend()
    private = cls.generate()
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return private, raw.hex()


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _decode(text):
    raw = base64.b64decode(text, validate=True)
    if _b64(raw) != text:
        raise PlaneBError(E_PLANE_B_THRESHOLD, "noncanonical encoding")
    return raw


def sign_dsse_envelope(payload_type: str, payload: bytes, signers: Sequence[tuple[str, object]]) -> dict[str, object]:
    cls, _ = signing.signing_backend()
    msg, sigs = dsse_pae(payload_type, payload), []
    for principal, private in signers:
        if not isinstance(private, cls):
            raise PlaneBError(E_PLANE_B_THRESHOLD)
        sigs.append({"keyid": principal, "sig": _b64(private.sign(msg))})
    return {"payloadType": payload_type, "payload": _b64(payload), "signatures": sigs}


def verify_dsse_threshold(envelope: Mapping[str, object], key_registry: Mapping[str, str], *,
                          expected_payload_type: str = IN_TOTO_PAYLOAD_TYPE) -> tuple[str, str, bytes]:
    if not isinstance(envelope, Mapping) or set(envelope.keys()) != {"payloadType", "payload", "signatures"}:
        raise _EnvelopeShapeError("unexpected envelope keys")
    try:
        sigs = envelope["signatures"]
        if (envelope["payloadType"] != expected_payload_type or type(envelope["payload"]) is not str
                or not isinstance(sigs, list) or len(sigs) != 2):
            raise PlaneBError(E_PLANE_B_THRESHOLD)
        for sig in sigs:
            if (not isinstance(sig, Mapping) or set(sig.keys()) != {"keyid", "sig"}
                    or type(sig["keyid"]) is not str or type(sig["sig"]) is not str):
                raise _EnvelopeShapeError("unexpected signature keys")
        payload = _decode(envelope["payload"])
        msg = dsse_pae(expected_payload_type, payload)
        a, b = (sig["keyid"] for sig in sigs)
        if a == b or not all(NONHUMAN_PRINCIPAL_RE.fullmatch(p) for p in (a, b)):
            raise PlaneBError(E_PLANE_B_THRESHOLD)
        if signing.key_id(key_registry[a]) == signing.key_id(key_registry[b]):
            raise PlaneBError(E_PLANE_B_THRESHOLD, "one key cannot supply two votes")
        for sig in sigs:
            if not signing.verify(key_registry[sig["keyid"]], _decode(sig["sig"]).hex(), msg):
                raise PlaneBError(E_PLANE_B_THRESHOLD)
        return a, b, payload
    except (KeyError, ValueError, TypeError, signing.Refused) as err:
        raise PlaneBError(E_PLANE_B_THRESHOLD) from err


def verify_prefix_continuity(parent_bytes: bytes, current_bytes: bytes) -> None:
    if not current_bytes.startswith(parent_bytes):
        raise PlaneBError(E_PLANE_B_TRUNCATED, "prefix changed")


@dataclass(frozen=True)
class LedgerEntry:
    seq: int
    prev_sha256: bytes
    entry_sha256: bytes
    created_ms: int


@dataclass(frozen=True)
class LedgerSeal:
    seal_seq: int
    first_seq: int
    last_seq: int
    line_count: int
    lines_sha256: bytes
    bundle_v03: dict


@dataclass(frozen=True)
class LedgerVerificationReport:
    entry_count: int
    seal_count: int
    sigstore_verdict: str


def _encode(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _broken(detail):
    return PlaneBError(E_PLANE_B_TRUNCATED, f"{E_LEDGER_SEAL_BROKEN}: {detail}")


def _target(first, last, digest):
    return dict(first_seq=first, last_seq=last, line_count=last - first + 1, lines_sha256=digest.hex())


def _statement(target):
    return _encode({"_type": "https://in-toto.io/Statement/v1", "predicateType": SCAI_PREDICATE_TYPE,
                    "subject": [{"name": "ledger.intoto.jsonl", "digest": {"sha256": target["lines_sha256"]}}],
                    "predicate": {"attributes": [{"attribute": "csl.ledger.closed", "target": target}]}})


def _bundle(envelope, key_registry):
    hint = "+".join(signing.key_id(key_registry[s["keyid"]]) for s in envelope["signatures"])
    material = {"publicKey": {"hint": hint}, "tlogEntries": [],
                "timestampVerificationData": {"rfc3161Timestamps": []}}
    return {"mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "verificationMaterial": material, "dsseEnvelope": envelope}


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def _pinned_keys(path, registry):
    """Local root format: {"keys": {principal: Ed25519 hex or signing.key_id}}."""
    root = json.loads(path.read_bytes(), object_pairs_hook=_unique_object)
    if not isinstance(root, dict) or root.keys() != {"keys"} or not isinstance(root["keys"], dict):
        raise ValueError("invalid root")
    keys = {}
    for name, pin in root["keys"].items():
        if not NONHUMAN_PRINCIPAL_RE.fullmatch(name) or type(pin) is not str:
            raise ValueError("invalid pin")
        if re.fullmatch(r"ed25519:[0-9a-f]{32}", pin):
            if name in registry and signing.key_id(registry[name]) == pin:
                keys[name] = registry[name]
        else:
            signing.parse_public_key(pin)
            if registry.get(name) == pin:
                keys[name] = pin
    return keys


@dataclass(frozen=True)
class _SignerPolicy:
    keys: tuple[str, ...]

    def verify(self, certificate):
        if certificate.public_key().public_bytes_raw().hex() not in self.keys:
            raise PlaneBError(E_PLANE_B_THRESHOLD, "untrusted certificate")


def _offline_checker(module, path, pinned):
    # Use only offline APIs. The provider may impose further requirements
    # (e.g. a certificate or a single signature). Never ignore a rejection.
    if callable(check := getattr(module, "verify_bundle_offline", None)):
        return lambda bundle: check(bundle, path)
    try:
        api = getattr(module, "verify", None)
        if api is None and hasattr(module, "__path__"):
            api = importlib.import_module("sigstore.verify")
        cls = api.Verifier
        try:
            verifier = cls(trusted_root=path)
        except TypeError:
            if hasattr(cls, "from_trusted_root"):
                verifier = cls.from_trusted_root(path)
            else:
                root = getattr(api, "TrustedRoot", None) or getattr(module, "TrustedRoot", None)
                if not hasattr(root, "from_file") or (loaded := root.from_file(path)) is None:
                    return None
                verifier = cls(trusted_root=loaded)
        if callable(check := getattr(verifier, "verify_bundle_offline", None)):
            return check
        if callable(getattr(verifier, "verify_bundle", None)):
            return lambda bundle: verifier.verify_bundle(bundle, offline=True)
        if not callable(getattr(verifier, "verify_dsse", None)):
            return None
        models = getattr(module, "models", None) or importlib.import_module("sigstore.models")
    except (AttributeError, ImportError, TypeError):
        return None

    def check_dsse(bundle):
        envelope = bundle["dsseEnvelope"]
        policy = _SignerPolicy(tuple(pinned[s["keyid"]] for s in envelope["signatures"]))
        result = verifier.verify_dsse(models.Bundle.from_json(_encode(bundle)), policy)
        return result == (IN_TOTO_PAYLOAD_TYPE, _decode(envelope["payload"]))

    return check_dsse


def _offline_verdict(bundles, trusted_root_path, key_registry):
    try:
        path = Path(trusted_root_path) if trusted_root_path is not None else None
        if not bundles or path is None or not path.is_file():
            return "UNVERIFIED"
        pinned = _pinned_keys(path, key_registry)
        if (check := _offline_checker(importlib.import_module("sigstore"), path, pinned)) is None:
            return "UNVERIFIED"
        for bundle in bundles:
            envelope = bundle["dsseEnvelope"]
            verify_dsse_threshold(envelope, pinned)
            if bundle != _bundle(envelope, pinned) or check(bundle) is not True:
                return "UNVERIFIED"
        return "VERIFIED"
    except Exception:
        # A missing optional backend, unreadable root or verifier error is
        # never evidence of trust.
        return "UNVERIFIED"


class PlaneBLedger:
    """Serialize writers through SQLite. Refuse an unmatched log/index after a torn commit."""

    def __init__(self, ledger_dir: Path, key_registry: Mapping[str, str], *, latch: TaintLatch | None = None):
        self._latch = latch if latch is not None else TaintLatch()
        self._latch.check_writable()
        self._keys, self._lock, self._size = dict(key_registry), threading.RLock(), 0
        if sqlite_wal_affected(sqlite3.sqlite_version):
            raise PlaneBError(E_PLANE_B_SQLITE_WAL_AFFECTED, sqlite3.sqlite_version)
        folder = (ledger_dir if isinstance(ledger_dir, Path) else Path(ledger_dir)).absolute()
        folder.mkdir(parents=True, exist_ok=True)
        self.log_path, self.index_path = folder / "ledger.intoto.jsonl", folder / "ledger.sqlite3"
        if os.name != "nt":
            # Closing a second descriptor for an open SQLite file drops POSIX process locks.
            with suppress(FileExistsError):
                os.close(os.open(self.index_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
            os.chmod(self.index_path, 0o600)
        with self._latch:
            self._conn = sqlite3.connect(self.index_path, timeout=30.0, check_same_thread=False)
        try:
            # The latch exits last so it also sees errors from SQLite's commit.
            with self._latch, self._conn as conn:
                # Concurrent first opens can hit SQLITE_BUSY switching to WAL without a busy wait.
                deadline = time.monotonic() + 30.0
                while True:
                    try:
                        conn.executescript(_SCHEMA)
                        break
                    except sqlite3.OperationalError as err:
                        if getattr(err, "sqlite_errorcode", None) != sqlite3.SQLITE_BUSY or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.01)
                for table in ("pb_entry", "pb_seal"):
                    for operation, suffix in (("UPDATE", "upd"), ("DELETE", "del")):
                        conn.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_no_{suffix} BEFORE {operation} ON {table} "
                                     "BEGIN SELECT RAISE(ABORT, 'E_PLANE_B_IMMUTABLE'); END")
                self._begin_write(force_audit=True)
        except BaseException:
            self._conn.close()
            raise

    def _stat_size(self):
        with suppress(FileNotFoundError):
            return self.log_path.stat().st_size
        return None

    def _length(self):
        return 0 if (size := self._stat_size()) is None else size

    def _begin_write(self, *, force_audit=False, bundles=None):
        # Reserve the writer slot before sampling either the index or the JSONL length.
        self._conn.execute("BEGIN IMMEDIATE")
        if (actual := self._length()) != self._size or force_audit:
            return self._audit(bundles, expected_size=actual)

    def _append(self, line):
        with self._latch:
            size = self._stat_size()
            if (0 if size is None else size) != self._size:
                raise _broken("log length changed, reopen and verify")
            flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0)
            if size is None:
                flags |= os.O_CREAT | os.O_EXCL
            fds, remaining, written_any = [], memoryview(line), False
            try:
                fds.append(os.open(self.log_path, flags, 0o600))
                fd = fds[0]
                while remaining:
                    written = os.write(fd, remaining)
                    if not written:
                        raise OSError(errno.EIO, "short log write")
                    written_any, remaining = True, remaining[written:]
                fsync_or_taint(fd, latch=self._latch)
                # First bytes of an empty log (also on retry after a zero-byte cancellation) sync the directory.
                if not size and os.name != "nt" and hasattr(os, "O_DIRECTORY"):
                    fds.append(os.open(str(self.log_path.parent), os.O_RDONLY | os.O_DIRECTORY))
                    fsync_or_taint(fds[-1], latch=self._latch)
                while fds:  # closed inside the taint boundary; popped first so a failed close is never retried
                    os.close(fds.pop())
            except BaseException as err:
                try:
                    # Bytes may be in the log (also on cancellation landing just as write returns): never CLEAN.
                    if written_any or (fds and _log_grew(fds[0], self._size)):
                        self._latch.taint(err)
                        if isinstance(err, OSError):
                            raise PlaneBError(E_DIO_TAINTED_EIO) from err
                    raise
                finally:
                    while fds:  # close quietly so cleanup never replaces the active exception
                        with suppress(OSError):
                            os.close(fds.pop())

    def append_entry(self, dsse_envelope: Mapping[str, object], *, created_ms: int | None = None) -> LedgerEntry:
        self._latch.check_writable()
        if not isinstance(dsse_envelope, Mapping):
            raise _EnvelopeShapeError("unexpected envelope keys")
        try:
            # Verify and persist the same immutable snapshot even if the
            # caller concurrently changes nested signature dictionaries.
            encoded = _encode(dict(dsse_envelope))
            envelope = json.loads(encoded)
        except (TypeError, ValueError) as err:
            raise PlaneBError(E_PLANE_B_THRESHOLD) from err
        a, b, _ = verify_dsse_threshold(envelope, self._keys)
        if len(encoded) > 262144:
            raise PlaneBError(E_PLANE_B_OVERSIZE)
        ts = time.time_ns() // 1_000_000 if created_ms is None else created_ms
        if type(ts) is not int or not -(1 << 63) <= ts < 1 << 63:
            raise ValueError("invalid created_ms")
        with self._lock:
            with self._latch, self._conn as conn:
                self._begin_write()
                head = conn.execute("SELECT seq, entry_sha256 FROM pb_entry ORDER BY seq DESC LIMIT 1").fetchone()
                seq, prev = (head[0] + 1, head[1]) if head else (1, _ZERO)
                line = _encode(dict(kind="entry", seq=seq, prev_sha256=prev.hex(), created_ms=ts, dsse=envelope)) + b"\n"
                digest = hashlib.sha256(line).digest()
                self._append(line)
                conn.execute("INSERT INTO pb_entry VALUES (?,?,?,?,?,?,?,?)",
                             (seq, prev, digest, encoded, IN_TOTO_PAYLOAD_TYPE, a, b, ts))
            self._size += len(line)
            return LedgerEntry(seq, prev, digest, ts)

    def close_batch_seal(self, signers: Sequence[tuple[str, object]]) -> LedgerSeal:
        with self._lock:
            with self._latch, self._conn as conn:
                last, count, first, digest = self._begin_write(force_audit=True)
                if last < first:
                    raise PlaneBError(E_PLANE_B_SEQ, "no unsealed entries")
                target = _target(first, last, digest)
                envelope = sign_dsse_envelope(IN_TOTO_PAYLOAD_TYPE, _statement(target), signers)
                verify_dsse_threshold(envelope, self._keys)
                bundle, seq = _bundle(envelope, self._keys), count + 1
                line = _encode(dict(kind="seal", seal_seq=seq, bundle_v03=bundle, **target)) + b"\n"
                self._append(line)
                conn.execute("INSERT INTO pb_seal VALUES (?,?,?,?,?,?,?)",
                             (seq, first, last, target["line_count"], digest, _encode(envelope), _encode(bundle)))
            self._size += len(line)
            return LedgerSeal(seq, first, last, target["line_count"], digest, bundle)

    def _lines(self):
        with suppress(FileNotFoundError), self.log_path.open("rb") as stream:
            yield from stream

    def _audit(self, bundles=None, *, expected_size):
        entries = self._conn.execute("SELECT * FROM pb_entry ORDER BY seq")
        seals = self._conn.execute("SELECT * FROM pb_seal ORDER BY seal_seq")
        last = count = size = 0
        first, prev, batch = 1, _ZERO, hashlib.sha256()
        gap = damaged = invalid_signature = False
        try:
            for raw in self._lines():
                size += len(raw)
                row = json.loads(raw, object_pairs_hook=_unique_object)
                if row["kind"] == "entry":
                    if row.keys() != _ENTRY_KEYS or (indexed := next(entries, None)) is None:
                        raise _broken("unexpected entry keys or missing index row")
                    if type(seq := row["seq"]) is not int or seq <= last:
                        raise PlaneBError(E_PLANE_B_SEQ, E_LEDGER_SEQ)
                    gap |= seq != last + 1
                    digest = hashlib.sha256(raw).digest()
                    damaged |= row["prev_sha256"] != prev.hex() or _encode(row) + b"\n" != raw
                    try:
                        a, b, _ = verify_dsse_threshold(row["dsse"], self._keys)
                        damaged |= indexed != (seq, prev, digest, _encode(row["dsse"]), IN_TOTO_PAYLOAD_TYPE,
                                               a, b, row["created_ms"])
                    except _EnvelopeShapeError:
                        raise
                    except PlaneBError:
                        # Defer classification until the matching seal. An
                        # altered sealed line also breaks its signed range.
                        invalid_signature = True
                    batch.update(raw)
                    last, prev = seq, digest
                elif row["kind"] == "seal":
                    if row.keys() != _SEAL_KEYS or (indexed := next(seals, None)) is None:
                        raise _broken("unexpected seal keys or missing index row")
                    count += 1
                    target = _target(first, last, batch.digest())
                    if not isinstance(bundle := row["bundle_v03"], dict) or bundle.keys() != _BUNDLE_KEYS:
                        raise _broken("unexpected bundle keys")
                    envelope = bundle["dsseEnvelope"]
                    _, _, body = verify_dsse_threshold(envelope, self._keys)
                    expected = dict(kind="seal", seal_seq=count, bundle_v03=_bundle(envelope, self._keys), **target)
                    if (gap or damaged or first > last or body != _statement(target) or raw != _encode(expected) + b"\n"
                            or indexed != (count, first, last, target["line_count"], batch.digest(),
                                           _encode(envelope), _encode(bundle))):
                        raise _broken("sealed range or signed digest changed")
                    if invalid_signature:
                        raise PlaneBError(E_PLANE_B_THRESHOLD)
                    if bundles is not None:
                        bundles.append(bundle)
                    first, batch = last + 1, hashlib.sha256()
                else:
                    raise _broken("unknown record")
        except (KeyError, TypeError, ValueError) as err:
            raise _broken("malformed record") from err
        if gap:
            raise PlaneBError(E_PLANE_B_SEQ, E_LEDGER_SEQ)
        if invalid_signature:
            raise PlaneBError(E_PLANE_B_THRESHOLD)
        # Check for out-of-band growth even after EOF. A verifier that later appends
        # must also remember the last good length, never a failed audit's length.
        if (damaged or next(entries, None) or next(seals, None) or size < self._size
                or size != expected_size or size != self._length()):
            raise _broken("length, chain or index mismatch")
        self._size = size
        return last, count, first, batch.digest()

    def verify_ledger(self, *, trusted_root_path: Path | None = None) -> LedgerVerificationReport:
        bundles = []
        # Reserve the writer slot without consulting the write latch during recovery.
        with self._lock, self._conn:
            entries, seals, first, _ = self._begin_write(force_audit=True, bundles=bundles)
        verdict = _offline_verdict(bundles, trusted_root_path, self._keys) if first > entries else "UNVERIFIED"
        return LedgerVerificationReport(entries, seals, verdict)

    def close(self):
        with self._lock:
            self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
