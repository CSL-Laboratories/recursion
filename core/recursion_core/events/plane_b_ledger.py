"""Append-only local DSSE log with a FULL-synchronous SQLite index and offline seals."""
from __future__ import annotations

import base64, binascii, enum, errno, hashlib, importlib, json, os, re, sqlite3, threading, time
from contextlib import AbstractContextManager, ExitStack, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from recursion_core.events.db import sqlite_wal_affected
from recursion_core.plugin_security import signing

E_PLANE_B_SQLITE_WAL_AFFECTED = "E_PLANE_B_SQLITE_WAL_AFFECTED"
E_PLANE_B_IMMUTABLE = "E_PLANE_B_IMMUTABLE"
E_PLANE_B_THRESHOLD = "E_PLANE_B_THRESHOLD"
E_PLANE_B_SEQ, E_LEDGER_SEQ = "E_PLANE_B_SEQ", "E_LEDGER_SEQ"
E_PLANE_B_TRUNCATED = "E_PLANE_B_TRUNCATED"
E_LEDGER_SEAL_BROKEN = "E_LEDGER_SEAL_BROKEN"
E_DIO_TAINTED_EIO = "E_DIO_TAINTED_EIO"
E_PLANE_B_OVERSIZE = "E_PLANE_B_OVERSIZE"
TAINT_ERRNOS, TAINT_WINERRORS = frozenset({errno.EIO, errno.ENOSPC, errno.EDQUOT}), frozenset({1117})
_SQLITE_TAINT_CODES = frozenset({10, 13, 22})  # IOERR, FULL, NOLFS
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
SCAI_PREDICATE_TYPE = "https://in-toto.io/attestation/scai/attribute-report/v0.3"
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
NONHUMAN_PRINCIPAL_RE = re.compile(r"^(?:agent|host):[a-z0-9][a-z0-9._-]{0,63}$")
_ZERO = bytes(32)
# A line is the envelope and the fields around it. A seal line is far shorter.
_MAX_ENVELOPE, _MAX_LINE = 262144, 262144 + 4096
_ENTRY_KEYS = {"kind", "seq", "prev_sha256", "created_ms", "dsse"}
_ENTRY_LINE = b'{"created_ms":%d,"dsse":%s,"kind":"entry","prev_sha256":"%s","seq":%d}\n'
_ENVELOPE_KEYS, _SIG_KEYS = {"payloadType", "payload", "signatures"}, {"keyid", "sig"}
_SEAL_KEYS = {"kind", "seal_seq", "first_seq", "last_seq", "line_count", "lines_sha256", "bundle_v03"}
_BUNDLE_KEYS = {"mediaType", "verificationMaterial", "dsseEnvelope"}
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
_ESCAPES = tuple(map(chr, range(32))) + ('"', "\\", "\x7f")
_SCHEMA = """
PRAGMA page_size = 4096; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS pb_entry(seq INTEGER PRIMARY KEY CHECK (seq >= 1),
    prev_sha256 BLOB NOT NULL CHECK (length(prev_sha256) = 32),
    entry_sha256 BLOB NOT NULL UNIQUE CHECK (length(entry_sha256) = 32),
    dsse_envelope BLOB NOT NULL CHECK (length(dsse_envelope) <= 262144),
    payload_type TEXT NOT NULL CHECK (payload_type = 'application/vnd.in-toto+json'),
    principal_a TEXT NOT NULL CHECK (principal_a GLOB 'agent:*' OR principal_a GLOB 'host:*'),
    principal_b TEXT NOT NULL CHECK (principal_b GLOB 'agent:*' OR principal_b GLOB 'host:*'),
    created_ms INTEGER NOT NULL, CHECK (principal_a <> principal_b)
) STRICT;
CREATE TABLE IF NOT EXISTS pb_seal(seal_seq INTEGER PRIMARY KEY CHECK (seal_seq >= 1),
    first_seq INTEGER NOT NULL, last_seq INTEGER NOT NULL CHECK (last_seq >= first_seq),
    line_count INTEGER NOT NULL CHECK (line_count = last_seq - first_seq + 1),
    lines_sha256 BLOB NOT NULL CHECK (length(lines_sha256) = 32),
    scai_envelope BLOB NOT NULL, bundle_v03 BLOB NOT NULL
) STRICT;"""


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
        terminal = False
        if isinstance(err, sqlite3.Error):
            code = getattr(err, "sqlite_errorcode", None)
            terminal = (type(code) is int and (code & 0xFF) in _SQLITE_TAINT_CODES
                        or any(p in str(err).lower() for p in ("database or disk is full", "disk i/o error")))
        elif isinstance(err, OSError):
            terminal = err.errno in TAINT_ERRNOS or getattr(err, "winerror", None) in TAINT_WINERRORS
        if terminal:
            self.taint(err)
            raise PlaneBError(E_DIO_TAINTED_EIO) from err


def fsync_or_taint(fd: int, *, latch: TaintLatch) -> None:
    with latch._sync, latch:
        os.fsync(fd)


def dsse_pae(payload_type: str | bytes, body: bytes) -> bytes:
    pt = payload_type.encode("utf-8") if isinstance(payload_type, str) else payload_type
    return b" ".join((b"DSSEv1", str(len(pt)).encode("ascii"), pt, str(len(body)).encode("ascii"), body))


def generate_ed25519_keypair() -> tuple[object, str]:
    cls, _ = signing.signing_backend()
    private = cls.generate()
    return private, private.public_key().public_bytes_raw().hex()


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _decode(text):
    if type(text) is str and _b64 is _B64 and base64.b64encode is _ENCODE64 and base64.b64decode is _DECODE64:
        raw = binascii.a2b_base64(text, strict_mode=True)
        # Strict decoding still permits extra padding and nonzero unused bits in the last sextet.
        tail = len(raw) % 3
        noncanonical = (len(text) != (len(raw) + 2) // 3 * 4 or tail == 1 and text[-3] not in "AQgw"
                        or tail == 2 and text[-2] not in "AEIMQUYcgkosw048")
    else:
        raw = base64.b64decode(text, validate=True)
        noncanonical = _b64(raw) != text
    if noncanonical:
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


def _has_keys(obj, keys):
    return (type(obj) is dict or isinstance(obj, Mapping)) and set(obj.keys()) == keys


def verify_dsse_threshold(envelope: Mapping[str, object], key_registry: Mapping[str, str], *,
                          expected_payload_type: str = IN_TOTO_PAYLOAD_TYPE) -> tuple[str, str, bytes]:
    if not _has_keys(envelope, _ENVELOPE_KEYS):
        raise _EnvelopeShapeError("unexpected envelope keys")
    try:
        # Read each field once: the caller can change its containers between a check and a use.
        payload_type, text, sigs = envelope["payloadType"], envelope["payload"], envelope["signatures"]
        if (type(payload_type) is not str or payload_type != expected_payload_type or type(text) is not str
                or not isinstance(sigs, list) or len(sigs := list(sigs)) != 2):
            raise PlaneBError(E_PLANE_B_THRESHOLD)
        (a, sa), (b, sb) = [(sig["keyid"], sig["sig"]) if _has_keys(sig, _SIG_KEYS) else (None, None)
                            for sig in sigs]
        if type(a) is not str or type(sa) is not str or type(b) is not str or type(sb) is not str:
            raise _EnvelopeShapeError("unexpected signature keys")
        msg = dsse_pae(expected_payload_type, payload := _decode(text))
        if a == b or not NONHUMAN_PRINCIPAL_RE.fullmatch(a) or not NONHUMAN_PRINCIPAL_RE.fullmatch(b):
            raise PlaneBError(E_PLANE_B_THRESHOLD)
        ka, kb = key_registry[a], key_registry[b]
        if signing.key_id(ka) == signing.key_id(kb):
            raise PlaneBError(E_PLANE_B_THRESHOLD, "one key cannot supply two votes")
        if not signing.verify(ka, _decode(sa).hex(), msg) or not signing.verify(kb, _decode(sb).hex(), msg):
            raise PlaneBError(E_PLANE_B_THRESHOLD)
        return a, b, payload
    except (KeyError, ValueError, TypeError, signing.Refused) as err:
        raise PlaneBError(E_PLANE_B_THRESHOLD) from err


def verify_prefix_continuity(parent_bytes: bytes, current_bytes: bytes) -> None:
    # bytes.startswith also takes a tuple, which is no prefix: (x, b"") would answer for any log.
    if not (type(parent_bytes) is type(current_bytes) is bytes and current_bytes.startswith(parent_bytes)):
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
    if json.dumps is not _DUMPS:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    fields = value.copy() if type(value) is dict and len(value) == 3 else None
    if fields:
        # Small envelopes cost less to encode locally than to dispatch.
        for key, item in fields.items():
            if type(key) is str and key == "payload" and type(item) is str and len(item) < 2048:
                return _ENCODER.encode(value).encode("ascii")
    if os.environ.get("RECURSION_NATIVE", "").strip() != "0":
        from recursion_core.plugin_security import _native_dispatch as nd
        encode = nd.impl("jcs_canonicalize")
        if encode is not nd._canonicalize:
            try:
                # V0 agrees on its domain except for DEL. Wider integers, floats,
                # Unicode and values beyond native limits still belong to json.
                raw = encode(value, profile=nd.V0)
                if type(raw) is bytes and raw:
                    return raw.replace(b"\x7f", b"\\u007f")
            except Exception as err:
                if not str(getattr(err, "code", "")).startswith("E_JCS_"):
                    raise
    if fields and all(type(k) is str for k in fields) and fields.keys() == _ENVELOPE_KEYS:
        text = fields.pop("payload")
        if type(text) is str and text.isascii() and not any(c in text for c in _ESCAPES):
            # "payload" sorts first. Avoid escaping a large verbatim string character by character.
            rest = _ENCODER.encode(fields)[1:].encode("ascii")
            return b"".join((b'{"payload":"', text.encode("ascii"), b'",', rest))
    return _ENCODER.encode(value).encode("ascii")


def _broken(detail):
    return PlaneBError(E_PLANE_B_TRUNCATED, f"{E_LEDGER_SEAL_BROKEN}: {detail}")


def _target(first, last, digest):
    return dict(first_seq=first, last_seq=last, line_count=last - first + 1, lines_sha256=digest.hex())


def _statement(target):
    digest = target["lines_sha256"]
    if _encode is _ENCODE and json.dumps is _DUMPS and type(digest) is str and type(SCAI_PREDICATE_TYPE) is str:
        # The statement has three variable JSON values. Quote both strings even for non-hex inputs.
        quote = json.encoder.encode_basestring_ascii
        return ('{"_type":"https://in-toto.io/Statement/v1","predicate":{"attributes":['
                '{"attribute":"csl.ledger.closed","target":%s}]},"predicateType":%s,"subject":['
                '{"digest":{"sha256":%s},"name":"ledger.intoto.jsonl"}]}'
                % (_ENCODER.encode(target), quote(SCAI_PREDICATE_TYPE), quote(digest))).encode("ascii")
    return _encode({"_type": "https://in-toto.io/Statement/v1", "predicateType": SCAI_PREDICATE_TYPE,
                    "subject": [{"name": "ledger.intoto.jsonl", "digest": {"sha256": digest}}],
                    "predicate": {"attributes": [{"attribute": "csl.ledger.closed", "target": target}]}})


def _bundle(envelope, key_registry):
    hint = "+".join(signing.key_id(key_registry[s["keyid"]]) for s in envelope["signatures"])
    material = {"publicKey": {"hint": hint}, "tlogEntries": [], "timestampVerificationData": {"rfc3161Timestamps": []}}
    return {"mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "verificationMaterial": material, "dsseEnvelope": envelope}


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def _pinned_keys(path, registry):
    # Local root format: {"keys": {principal: Ed25519 hex or signing.key_id}}.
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
        if not bundles or trusted_root_path is None or not (path := Path(trusted_root_path)).is_file():
            return "UNVERIFIED"
        pinned = _pinned_keys(path, key_registry)
        if (check := _offline_checker(importlib.import_module("sigstore"), path, pinned)) is None:
            return "UNVERIFIED"
        for bundle in bundles:
            verify_dsse_threshold(envelope := bundle["dsseEnvelope"], pinned)
            if bundle != _bundle(envelope, pinned) or check(bundle) is not True:
                return "UNVERIFIED"
        return "VERIFIED"
    except Exception:
        # A missing optional backend, unreadable root or verifier error is
        # never evidence of trust.
        return "UNVERIFIED"


_B64, _ENCODE64, _DECODE64 = _b64, base64.b64encode, base64.b64decode
_DUMPS, _LOADS = json.dumps, json.loads
_ENCODE, _OFFLINE_VERDICT = _encode, _offline_verdict


class PlaneBLedger(AbstractContextManager):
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
                checkpoint = self._begin_write(force_audit=True)
            self._publish(checkpoint)
        except BaseException:
            self._conn.close()
            raise

    def _stat_size(self):
        with suppress(FileNotFoundError):
            return self.log_path.stat().st_size

    def _length(self):
        return 0 if (size := self._stat_size()) is None else size

    def _publish(self, checkpoint):
        # Rows are immutable SQLite tuples. Publish only after commit under the writer lock.
        self._entry, self._seal, self._size, self._batch_hash = checkpoint
        self._last_seq, self._prev_digest = (self._entry[0], self._entry[2]) if self._entry else (0, _ZERO)
        self._seal_count, self._first_unsealed = (self._seal[0], self._seal[2] + 1) if self._seal else (0, 1)

    def _append(self, line, expected_size=None):
        expected_size = self._size if expected_size is None else expected_size
        with self._latch, ExitStack() as files:
            if ((size := self._stat_size()) or 0) != expected_size:
                raise _broken("log length changed, reopen and verify")
            flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0)
            if fresh := size is None:
                flags |= os.O_CREAT | os.O_EXCL
            fd = os.open(self.log_path, flags, 0o600)
            files.callback(os.close, fd)
            if os.fstat(fd).st_size != expected_size:
                raise _broken("log length changed during open")
            remaining = memoryview(line)
            while remaining:
                if not (written := os.write(fd, remaining)):
                    raise OSError(errno.EIO, "short log write")
                remaining = remaining[written:]
            fsync_or_taint(fd, latch=self._latch)
            if fresh and os.name != "nt" and hasattr(os, "O_DIRECTORY"):
                dirfd = os.open(str(self.log_path.parent), os.O_RDONLY | os.O_DIRECTORY)
                files.callback(os.close, dirfd)
                fsync_or_taint(dirfd, latch=self._latch)

    def append_entry(self, dsse_envelope: Mapping[str, object], *, created_ms: int | None = None) -> LedgerEntry:
        self._latch.check_writable()
        if not isinstance(dsse_envelope, Mapping):
            raise _EnvelopeShapeError("unexpected envelope keys")
        try:
            # Verify and persist the same immutable snapshot even if the
            # caller concurrently changes nested signature dictionaries.
            envelope = json.loads(encoded := _encode(dict(dsse_envelope)))
        except (TypeError, ValueError, RecursionError, RuntimeError) as err:
            raise PlaneBError(E_PLANE_B_THRESHOLD) from err
        a, b, _ = verify_dsse_threshold(envelope, self._keys)
        del _
        if len(encoded) > _MAX_ENVELOPE:
            raise PlaneBError(E_PLANE_B_OVERSIZE)
        ts = time.time_ns() // 1_000_000 if created_ms is None else created_ms
        if type(ts) is not int or not -(1 << 63) <= ts < 1 << 63:
            raise ValueError("invalid created_ms")
        with self._lock:
            with self._latch, self._conn as conn:
                entry, seal, size, batch = self._begin_write()
                seq, prev = (entry[0] + 1, entry[2]) if entry else (1, _ZERO)
                # Seven members in a verified envelope. Duplicate names can coalesce on json.loads.
                if _encode is _ENCODE and json.dumps is _DUMPS and json.loads is _LOADS and encoded.count(b'":') == 7:
                    line = _ENTRY_LINE % (ts, encoded, prev.hex().encode("ascii"), seq)
                else:
                    line = _encode(dict(kind="entry", seq=seq, prev_sha256=prev.hex(), created_ms=ts, dsse=envelope)) + b"\n"
                digest = hashlib.sha256(line).digest()
                batch.update(line)
                self._append(line, size)
                entry = (seq, prev, digest, encoded, IN_TOTO_PAYLOAD_TYPE, a, b, ts)
                conn.execute("INSERT INTO pb_entry VALUES (?,?,?,?,?,?,?,?)", entry)
            self._publish((entry, seal, size + len(line), batch))
            return LedgerEntry(seq, prev, digest, ts)

    def close_batch_seal(self, signers: Sequence[tuple[str, object]]) -> LedgerSeal:
        with self._lock:
            with self._latch, self._conn as conn:
                entry, seal, size, batch = self._begin_write(force_audit=True)
                seq, first = (seal[0] + 1, seal[2] + 1) if seal else (1, 1)
                if not entry or (last := entry[0]) < first:
                    raise PlaneBError(E_PLANE_B_SEQ, "no unsealed entries")
                target = _target(first, last, digest := batch.digest())
                envelope = sign_dsse_envelope(IN_TOTO_PAYLOAD_TYPE, _statement(target), signers)
                verify_dsse_threshold(envelope, self._keys)
                bundle = _bundle(envelope, self._keys)
                line = _encode(dict(kind="seal", seal_seq=seq, bundle_v03=bundle, **target)) + b"\n"
                self._append(line, size)
                seal = (seq, first, last, target["line_count"], digest, _encode(envelope), _encode(bundle))
                conn.execute("INSERT INTO pb_seal VALUES (?,?,?,?,?,?,?)", seal)
            self._publish((entry, seal, size + len(line), hashlib.sha256()))
            return LedgerSeal(seq, first, last, target["line_count"], digest, bundle)

    def _lines(self, offset):
        with suppress(FileNotFoundError), self.log_path.open("rb") as stream:
            stream.seek(offset)
            while raw := stream.readline(_MAX_LINE + 1):
                if len(raw) > _MAX_LINE:
                    raise _broken("oversized record")
                yield raw

    def _begin_write(self, *, force_audit=False, bundles=None):
        # Reserve the writer slot before sampling either the index or the JSONL length.
        self._conn.execute("BEGIN IMMEDIATE")
        expected_size = self._length()
        if force_audit or expected_size < self._size:
            entry = seal = None
            last = count = size = 0
            first, prev, batch = 1, _ZERO, hashlib.sha256()
            entries = self._conn.execute("SELECT * FROM pb_entry ORDER BY seq")
            seals = self._conn.execute("SELECT * FROM pb_seal ORDER BY seal_seq")
        else:
            entry, seal, size, batch = self._entry, self._seal, self._size, self._batch_hash.copy()
            last, count, first, prev = self._last_seq, self._seal_count, self._first_unsealed, self._prev_digest
            if size == expected_size:
                # A peer's entire append may have been cut back to our exact checkpoint.
                if self._conn.execute("SELECT EXISTS(SELECT 1 FROM pb_entry WHERE seq > ?) "
                                      "OR EXISTS(SELECT 1 FROM pb_seal WHERE seal_seq > ?)", (last, count)).fetchone()[0]:
                    raise _broken("index ahead of log")
                return entry, seal, size, batch
            # Consume the full checkpoint rows before replaying only the new suffix.
            entries = self._conn.execute("SELECT * FROM pb_entry WHERE seq >= ? ORDER BY seq", (last,))
            seals = self._conn.execute("SELECT * FROM pb_seal WHERE seal_seq >= ? ORDER BY seal_seq", (count,))
            if (entry and next(entries, None) != entry) or (seal and next(seals, None) != seal):
                raise _broken("checkpoint index row changed")
        gap = damaged = invalid_signature = False
        decoder = json.JSONDecoder(object_pairs_hook=_unique_object)
        try:
            for raw in self._lines(size):
                size += len(raw)
                if json.loads is _LOADS and decoder.object_pairs_hook is _unique_object and raw.startswith(b'{"'):
                    row = decoder.decode(raw.decode("utf-8", "surrogatepass"))
                else:
                    row = json.loads(raw, object_pairs_hook=_unique_object)
                if row["kind"] == "entry":
                    if row.keys() != _ENTRY_KEYS or (entry := next(entries, None)) is None:
                        raise _broken("unexpected entry keys or missing index row")
                    if type(seq := row["seq"]) is not int or seq <= last:
                        raise PlaneBError(E_PLANE_B_SEQ, E_LEDGER_SEQ)
                    gap |= seq != last + 1
                    digest = hashlib.sha256(raw).digest()
                    # true and 1.0 equal the index's 1, so the tuple comparison below cannot tell them apart.
                    ts, encoded = row["created_ms"], None
                    if row["prev_sha256"] != prev.hex():
                        damaged = True
                    elif type(ts) is int and _encode is _ENCODE and json.dumps is _DUMPS:
                        encoded = _encode(row["dsse"])
                        if len(entry) == 8 and encoded == entry[3]:  # Drop the copy before decoding the payload.
                            encoded = entry[3]
                        damaged |= _ENTRY_LINE % (ts, encoded, prev.hex().encode("ascii"), seq) != raw
                    else:
                        damaged |= _encode(row) + b"\n" != raw or type(ts) is not int
                    try:
                        a, b, _ = verify_dsse_threshold(row["dsse"], self._keys)
                        del _
                        damaged |= entry != (seq, prev, digest, encoded or _encode(row["dsse"]), IN_TOTO_PAYLOAD_TYPE, a, b, ts)
                    except _EnvelopeShapeError:
                        raise
                    except PlaneBError:
                        # Defer classification until the matching seal. An
                        # altered sealed line also breaks its signed range.
                        invalid_signature = True
                    del encoded, row
                    batch.update(raw)
                    last, prev = seq, digest
                elif row["kind"] == "seal":
                    if row.keys() != _SEAL_KEYS or (seal := next(seals, None)) is None:
                        raise _broken("unexpected seal keys or missing index row")
                    count += 1
                    target = _target(first, last, batch.digest())
                    if not isinstance(bundle := row["bundle_v03"], dict) or bundle.keys() != _BUNDLE_KEYS:
                        raise _broken("unexpected bundle keys")
                    envelope = bundle["dsseEnvelope"]
                    _, _, body = verify_dsse_threshold(envelope, self._keys)
                    expected = dict(kind="seal", seal_seq=count, bundle_v03=_bundle(envelope, self._keys), **target)
                    if (gap or damaged or first > last or body != _statement(target) or raw != _encode(expected) + b"\n"
                            or seal != (count, first, last, target["line_count"], batch.digest(),
                                        _encode(envelope), _encode(bundle))):
                        raise _broken("sealed range or signed digest changed")
                    if invalid_signature:
                        raise PlaneBError(E_PLANE_B_THRESHOLD)
                    if bundles is not None:
                        bundles.append(bundle)
                    first, batch = last + 1, hashlib.sha256()
                else:
                    raise _broken("unknown record")
        except (KeyError, TypeError, ValueError, RecursionError) as err:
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
        return entry, seal, size, batch

    def verify_ledger(self, *, trusted_root_path: Path | None = None) -> LedgerVerificationReport:
        bundles = [] if trusted_root_path is not None or _offline_verdict is not _OFFLINE_VERDICT else None
        # Reserve the writer slot without consulting the write latch during recovery.
        with self._lock:
            with self._conn:
                checkpoint = self._begin_write(force_audit=True, bundles=bundles)
            self._publish(checkpoint)
            entries, seals, first = self._last_seq, self._seal_count, self._first_unsealed
        verdict = _offline_verdict(bundles, trusted_root_path, self._keys) if first > entries else "UNVERIFIED"
        return LedgerVerificationReport(entries, seals, verdict)

    def close(self):
        with self._lock:
            self._conn.close()

    def __exit__(self, *exc):
        self.close()
