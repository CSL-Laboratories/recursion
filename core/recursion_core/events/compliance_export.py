"""Offline compliance bundles with optional external principal -> public key pins."""
from __future__ import annotations

import base64, contextvars, errno, hashlib, json, math, os, re, shutil, socket, sqlite3, stat
import struct, sys, tempfile, threading, time
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path

from recursion_core.plugin_security import Refused, _native_dispatch, signing
from recursion_core.plugin_security.canonical import canonical, parse

E_COMPLIANCE_SEAL_MISMATCH = "E_COMPLIANCE_SEAL_MISMATCH"
E_COMPLIANCE_NETWORK_EGRESS = "E_COMPLIANCE_NETWORK_EGRESS"
E_COMPLIANCE_VERIFY_SLOW = "E_COMPLIANCE_VERIFY_SLOW"

_PROVENANCE, _ROOT = "provenance.sigstore.json", "trusted_root.json"
_LINES, _ITE = "attestations.intoto.jsonl", "ite5_envelope.dsse.json"
_SEAL, _EU, _MANIFEST = "scai_seal.json", "eu_art50_manifest.json", "MANIFEST.json"
_FILES = (_PROVENANCE, _ROOT, _LINES, _ITE, _SEAL, _EU)
_MEDIA, _PT = "application/vnd.dev.sigstore.bundle.v0.3+json", "application/vnd.in-toto+json"
_SCAI, _STATEMENT = "https://in-toto.io/attestation/scai/attribute-report/v0.3", "https://in-toto.io/Statement/v1"
_MACHINE = re.compile(r"(?:agent|host):[a-z0-9][a-z0-9._-]{0,63}")
_HUMAN = re.compile(r"human:[a-z0-9][a-z0-9._-]{0,63}")
_HEAD_PRE, _MISSING = b'{"payload":"', object()
_EMPTY_TAIL = b'","payloadType":"' + _PT.encode("ascii") + b'","signatures":[]}'
_PAD2, _PAD1 = frozenset(b"AQgw"), frozenset(b"AEIMQUYcgkosw048")
_USE_SQLITE, _SQL_N = sqlite3.sqlite_version_info >= (3, 45, 0), 256
_SQL_TMPL = "SELECT 1 FROM (VALUES {}) WHERE NOT json_valid(column1, 1) LIMIT 1"
_SQL_FULL = _SQL_TMPL.format(",".join(["(?)"] * _SQL_N))
_EXP_RE = (re.compile(rb"e\+?[0-9]{2,}(?=[,}\]\s]|$)"), re.compile(rb"E\+?[0-9]{2,}(?=[,}\]\s]|$)"))
_FRAME, _PURE_LIMIT, _REAL_SOCKET = 1 << 20, 65536, socket.socket
_lock, _egress_tls = threading.Lock(), threading.local()
_egress_scopes = contextvars.ContextVar("_csl_compliance_egress_scopes", default=())
_audit_installed, _users = False, 0
_SOCKET_METHODS = ("send", "sendall", "sendto", "sendmsg", "sendfile", "connect", "connect_ex")
_SOCKET_APIS = ("socket create_connection getaddrinfo gethostbyname gethostbyname_ex "
                "gethostbyaddr getfqdn getnameinfo socketpair").split()


class ComplianceExportError(RuntimeError):
    def __init__(self, code, detail):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


def _check(ok, detail):
    if not ok:
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, detail)


class _GuardScope:
    active = True


def _is_guarded():
    return any(s.active for s in _egress_scopes.get() + getattr(_egress_tls, "scopes", ()))


def _inherit(start):
    def launch(thread, *args, **kwargs):
        scopes = tuple(dict.fromkeys(s for s in _egress_scopes.get() + getattr(_egress_tls, "scopes", ()) if s.active))
        if not scopes:
            return start(thread, *args, **kwargs)
        run = thread.run

        def child():
            _egress_tls.scopes, thread.run = scopes, run
            return run()

        thread.run = child
        try:
            return start(thread, *args, **kwargs)
        except BaseException:
            thread.run = run
            raise
    return launch


def _audit_socket(event, args):
    if event.startswith("socket.") and _is_guarded():
        raise ComplianceExportError(E_COMPLIANCE_NETWORK_EGRESS, f"blocked {event}")


def _wrap(orig):
    if isinstance(orig, type):
        class SocketMeta(type(orig)):
            def __instancecheck__(cls, obj):
                return isinstance(obj, orig) if cls is GuardedSocket else super().__instancecheck__(obj)

        class GuardedSocket(orig, metaclass=SocketMeta):
            __init__ = _wrap(orig.__init__)
        return GuardedSocket

    def guarded(*args, **kwargs):
        if _is_guarded():
            raise ComplianceExportError(E_COMPLIANCE_NETWORK_EGRESS, "offline bundle operation")
        return orig(*args, **kwargs)
    return guarded


@contextmanager
def _offline_egress_guard():
    """Cover captured socket references via audit and patched APIs via wrappers."""
    global _users, _saved, _saved_methods, _audit_installed, _start
    with _lock:
        if not _audit_installed:
            sys.addaudithook(_audit_socket)
            _audit_installed = True
        if not _users:
            _saved = {name: getattr(socket, name) for name in _SOCKET_APIS if hasattr(socket, name)}
            vars(socket).update({name: _wrap(orig) for name, orig in _saved.items()})
            # Restore inherited methods by removing the temporary class attributes.
            _saved_methods = {n: _REAL_SOCKET.__dict__.get(n, _MISSING)
                              for n in _SOCKET_METHODS if hasattr(_REAL_SOCKET, n)}
            for n in _saved_methods:
                setattr(_REAL_SOCKET, n, _wrap(getattr(_REAL_SOCKET, n)))
            _start = threading.Thread.start
            threading.Thread.start = _inherit(_start)  # Also covers threads with an empty context.
        _users += 1
    scope = _GuardScope()
    token = _egress_scopes.set((*_egress_scopes.get(), scope))
    previous = getattr(_egress_tls, "scopes", ())
    _egress_tls.scopes = (*previous, scope)
    try:
        yield
    finally:
        scope.active, _egress_tls.scopes = False, previous
        _egress_scopes.reset(token)
        with _lock:
            _users -= 1
            if not _users:
                vars(socket).update(_saved)
                for n, orig in _saved_methods.items():
                    delattr(_REAL_SOCKET, n) if orig is _MISSING else setattr(_REAL_SOCKET, n, orig)
                threading.Thread.start = _start
                _saved = _saved_methods = None


@contextmanager
def _checked_format():
    try:
        yield
    except (KeyError, IndexError, TypeError, ValueError, AttributeError, ArithmeticError, RecursionError, Refused):
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "malformed bundle or key material") from None


# Unkeyed BLAKE3, first 32 output bytes only. The recursive split puts the
# largest complete power-of-two subtree strictly below the input on the left.
_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_MIX = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
_START, _END, _PARENT, _OUTPUT = 1, 2, 4, 8


def _compress(chain, words, counter, length, flags):
    v, mask = [*chain, *_IV[:4], counter, 0, length, flags], 0xFFFFFFFF
    for _ in range(7):
        for i, (a, b, c, d) in enumerate(_MIX):
            for w, r1, r2 in ((words[2 * i], 16, 12), (words[2 * i + 1], 8, 7)):
                v[a] = (v[a] + v[b] + w) & mask
                v[d] = ((v[d] ^ v[a]) >> r1) | (((v[d] ^ v[a]) << (32 - r1)) & mask)
                v[c] = (v[c] + v[d]) & mask
                v[b] = ((v[b] ^ v[c]) >> r2) | (((v[b] ^ v[c]) << (32 - r2)) & mask)
        words = [words[n] for n in _PERM]
    return [v[n] ^ v[n + 8] for n in range(8)]


def _tree(data, counter, output):
    if len(data) > 1024:
        split = 1 << ((len(data) - 1).bit_length() - 1)
        left, right = _tree(data[:split], counter, 0), _tree(data[split:], counter + split // 1024, 0)
        return _compress(_IV, left + right, 0, 64, _PARENT | output)
    chain = _IV
    for pos in range(0, max(1, len(data)), 64):
        block = data[pos:pos + 64]
        flags = (_START if pos == 0 else 0) | (_END | output if pos + 64 >= len(data) else 0)
        chain = _compress(chain, struct.unpack("<16I", block.ljust(64, b"\0")), counter, len(block), flags)
    return chain


def _sha(data):
    return hashlib.sha256(data).hexdigest()


# Reuse work across assembly, staged verification and later offline reads.
# Keys are SHA-256 digests already verified against the actual bytes. Neither
# cache retains event data or accepts an unverified caller or manifest digest.
_cache_lock = threading.Lock()
_small_hashes, _line_summaries = OrderedDict(), OrderedDict()


def _cached(cache, key, compute):
    with _cache_lock:
        if key in cache:
            cache.move_to_end(key)
            return cache[key]
    value = compute()
    with _cache_lock:
        cache[key] = value
        len(cache) > 16 and cache.popitem(last=False)
    return value


def _small_blake3(data):
    return struct.pack("<8I", *_tree(data, 0, _OUTPUT)).hex()


def _blake3(data, digest, sha):
    if digest is None:
        return None if len(data) > _PURE_LIMIT else _cached(_small_hashes, sha, lambda: _small_blake3(data))
    if len(data) > _FRAME:
        data = b"".join(digest(data[i:i + _FRAME]) for i in range(0, len(data), _FRAME))
    return digest(data).hex()


def _file_record(data, digest):
    sha = _sha(data)
    b3 = _blake3(data, digest, sha)
    item = {"sha256": sha, "size_bytes": len(data), "blake3": b3}
    if b3 is None or len(data) > _FRAME:
        item["blake3_mode"] = "deferred_native_required" if b3 is None else "chunked_1m"
    return item


def _with_blake3(operation):
    # Resolve once per manifest. In the stdlib lane even the first call to
    # the selected function can report that BLAKE3 is unavailable.
    try:
        return operation(_native_dispatch.impl("blake3_hash"))
    except _native_dispatch.NativeDispatchError as exc:
        if exc.code != "E_NATIVE_REQUIRED":
            raise
        return operation(None)


def _metadata(files):
    return _with_blake3(lambda digest: {name: _file_record(data, digest) for name, data in files.items()})


def _verify_records(files, entries, digest):
    verified, fields = True, {"sha256", "size_bytes", "blake3"}
    for name in _FILES:
        data, entry = files[name], entries[name]
        sha, value, mode = _sha(data), entry["blake3"], entry.get("blake3_mode")
        _check(type(entry["size_bytes"]) is int and entry["size_bytes"] == len(data) and entry["sha256"] == sha,
               "manifest size or SHA-256")
        if mode == "deferred_native_required":
            _check(entry.keys() == fields | {"blake3_mode"} and len(data) > _PURE_LIMIT and value is None,
                   "invalid deferred BLAKE3")
            verified = False
            continue
        framed = len(data) > _FRAME
        _check(entry.keys() == (fields | {"blake3_mode"} if framed else fields) and (not framed or mode == "chunked_1m")
               and re.fullmatch(r"[0-9a-f]{64}", value), "BLAKE3 frame mode or encoding")
        expected = _blake3(data, digest, sha)
        verified = False if expected is None else (_check(value == expected, "BLAKE3 digest") or verified)
    return verified


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _decode(text):
    raw = base64.b64decode(text, validate=True)
    _check(_b64(raw) == text, "noncanonical base64")
    return raw


def _finite_float(text):
    if not math.isfinite(float(text)):
        raise ValueError(text)


def _unique_obj(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


_DEC_CONST = json.JSONDecoder(parse_constant=_finite_float, object_pairs_hook=_unique_obj)
_DEC_STRICT = json.JSONDecoder(parse_constant=_finite_float, parse_float=_finite_float, object_pairs_hook=_unique_obj)


def _has_big_num(buf):
    return (any(p.search(buf) is not None for p in _EXP_RE)
            or (len(buf) > 296 and any(buf[i:i + 16].isdigit() for i in range(0, len(buf) - 15, 280))))


def _payload(raw):
    # Signatures are binary. Only the statement body is a strict JSON object.
    _check(raw and b"\0" not in raw and (b"\\u0000" not in raw or b"\\u0000" not in raw.replace(b"\\\\", b"")),
           "invalid DSSE payload")
    try:
        doc = (_DEC_STRICT if _has_big_num(raw) else _DEC_CONST).decode(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "invalid DSSE payload") from None
    _check(type(doc) is dict, "invalid DSSE payload")
    return raw


def _pae(body):
    pt = _PT.encode("ascii")
    return b" ".join((b"DSSEv1", str(len(pt)).encode("ascii"), pt, str(len(body)).encode("ascii"), body))


def _compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _line(event, run_id):
    if isinstance(event, dict) and "payloadType" in event:
        _payload(_decode(event["payload"]))
        return _compact(event) + b"\n"
    raw = _compact(event)
    statement = {"_type": _STATEMENT, "subject": [{"name": run_id, "digest": {"sha256": _sha(raw)}}],
                 "predicateType": "urn:csl:event:v1", "predicate": json.loads(raw)}
    return _compact({"payloadType": _PT, "payload": _b64(_compact(statement)), "signatures": []}) + b"\n"


def _event_data(events, run_id):
    try:
        return b"".join(_line(event, run_id) for event in (() if events is None else events))
    except ComplianceExportError:
        raise
    except Exception:
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "invalid event data") from None


# A 64-byte signature encodes to 85 full base64 digits and two significant
# bits in the final digit. Other DSSE key or signature forms use the parser.
_SIG = rb'\{"keyid":"[a-zA-Z0-9:._-]+","sig":"[a-zA-Z0-9+/]{85}[AQgw]=="\}'
_KEY_ID = re.compile(rb'"keyid":"([a-zA-Z0-9:._-]+)"')
_FRAME_RE = re.compile(rb'\{"payload":"([A-Za-z0-9+/]+={0,2})","payloadType":"' + re.escape(_PT.encode("ascii"))
                       + rb'","signatures":\[(?:' + _SIG + rb'(?:,' + _SIG + rb')*)?\]\}\n')


def _decode_fast_field(field):
    _check(field and not (len(field) & 3) and (field[-1] != 61 or (
        field[-3] in _PAD2 if field[-2] == 61 else field[-2] in _PAD1)), "invalid DSSE payload")
    try:
        raw = base64.b64decode(field, validate=True)
    except ValueError:
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "invalid DSSE payload") from None
    _check(raw and b"\0" not in raw and (raw[0] == 123 or raw.lstrip(b" \t\n\r").startswith(b"{")),
           "invalid DSSE payload")
    return raw


def _validate_line(line):
    # Recognize the exact compact frame without allocating a JSON object
    # per event. The aggregate seal authenticates all enclosed signatures.
    if match := _FRAME_RE.fullmatch(line):
        if b'},{"keyid":' in line:
            _check(len(ids := _KEY_ID.findall(line)) == len(set(ids)), "duplicate DSSE key")
        return _payload(_decode_fast_field(match[1]))
    row = json.loads(line)
    _check(row.keys() == {"payloadType", "payload", "signatures"} and row["payloadType"] == _PT
           and isinstance(row["signatures"], list) and _payload(_decode(row["payload"]))
           and _compact(row) + b"\n" == line, "invalid DSSE line")
    seen = set()
    for sig in row["signatures"]:
        _check(sig.keys() == {"keyid", "sig"} and isinstance(sig["keyid"], str) and sig["keyid"]
               and "\0" not in sig["keyid"] and sig["keyid"] not in seen
               and _decode(sig["sig"]), "invalid DSSE signature")
        seen.add(sig["keyid"])


def _check_batch(raws, texts, conn):
    probe = b" ".join(raws)
    _check(b"\\u0000" not in probe or b"\\u0000" not in probe.replace(b"\\\\", b""), "invalid DSSE payload")
    if conn is None:
        return [_payload(raw) for raw in raws]
    # Fast SQLite json_valid(x, 1) enforces RFC 8259 syntax under the 500ms/10k
    # SLO; unsigned batched lines allow duplicate keys (export/DSSE reject).
    sql = _SQL_FULL if len(texts) == _SQL_N else _SQL_TMPL.format(",".join(["(?)"] * len(texts)))
    _check(conn.execute(sql, texts).fetchone() is None, "invalid DSSE payload")
    _has_big_num(probe) and [_payload(raw) for raw in raws if _has_big_num(raw)]


def _compute_seal(data):
    # The LF is part of the sealed bytes. Validate each DSSE frame, but only
    # the aggregate needs threshold signature verification.
    _check(b"\r" not in data and b"\0" not in data, "invalid JSONL framing")
    rows = data.split(b"\n")
    _check(not rows.pop(), "missing final LF")
    digests, raws, texts, sha256 = [], [], [], hashlib.sha256
    pre_n, tail_n = len(_HEAD_PRE), len(_EMPTY_TAIL)
    conn = sqlite3.connect(":memory:") if _USE_SQLITE else None
    try:
        for row in rows:
            line = row + b"\n"
            if row.startswith(_HEAD_PRE) and row.endswith(_EMPTY_TAIL):
                raw = _decode_fast_field(row[pre_n:-tail_n])
                texts.append(raw.decode("utf-8"))
                raws.append(raw)
                if len(texts) >= _SQL_N:
                    _check_batch(raws, texts, conn)
                    raws[:], texts[:] = (), ()
            else:
                _validate_line(line)
            digests.append(sha256(line).hexdigest())
        texts and _check_batch(raws, texts, conn)
    except (UnicodeDecodeError, sqlite3.Error):
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "invalid DSSE payload") from None
    finally:
        conn is None or conn.close()
    summary = {"line_count": len(digests), "first_digest": digests[0] if digests else None,
               "last_digest": digests[-1] if digests else None}
    return dict(summary, predicateType=_SCAI, seal=_sha(_compact(dict(summary, ordered_line_digests=digests))))


def _seal(data, digest=None):
    # Only immutable bytes are admissible as a snapshot. Never expose the
    # cached summary itself to callers. Every field is a scalar.
    _check(type(data) is bytes, "expected immutable attestations")
    return dict(_cached(_line_summaries, _sha(data) if digest is None else digest, lambda: _compute_seal(data)))


def _transparency(run_id):
    return {"run_id": run_id, "regulation": "(EU) 2026/1744", "status": "VAULT-CANDIDATE",
            "article": "Art. 50", "annex_iii": {"deferred_until": "2027-12-02", "status": "VAULT-CANDIDATE"}}


def _principals(names):
    _check(len(names) in (2, 3) and names[0] != names[1] and all(_MACHINE.fullmatch(p) for p in names[:2])
           and (len(names) == 2 or _HUMAN.fullmatch(names[2])), "ITE-5 requires two distinct machine principals")


def _key_id(name, public):
    # An unresolved identity is not a public key. Never invent a key or
    # treat this marker as a usable Ed25519 pin.
    return signing.key_id(public) if public is not None else "deferred:" + name


def _make_root(public):
    keys = {}
    for name, value in public.items():
        kid = _key_id(name, value)
        _check(kid not in keys, "duplicate key")
        keys[kid] = {"keytype": "ed25519", "scheme": "ed25519", "principal": name, "keyval": {"public": value}}
    ids = [kid for kid, key in keys.items() if _MACHINE.fullmatch(key["principal"])]
    return {"signed": {"_type": "root", "version": 1, "spec_version": "1.0.31", "keys": keys,
                       "roles": {"root": {"threshold": 2, "keyids": ids}}}, "signatures": []}


def _read_root(root):
    meta = root["signed"]
    _check(meta["_type"] == "root" and type(meta["version"]) is int and meta["version"] >= 1
           and meta["spec_version"].startswith("1.") and isinstance(root["signatures"], list), "root metadata")
    public, machines = {}, set()
    for kid, entry in meta["keys"].items():
        name, value = entry["principal"], entry["keyval"]["public"]
        _check(entry["keytype"] == entry["scheme"] == "ed25519" and name not in public
               and kid == _key_id(name, value), "invalid key binding")
        machines.add(kid) if _MACHINE.fullmatch(name) else _check(_HUMAN.fullmatch(name), "invalid principal")
        public[name] = value
    role = meta["roles"]["root"]
    _check(role["threshold"] == 2 and len(machines) >= 2 and set(role["keyids"]) == machines
           and len(role["keyids"]) == len(machines), "root threshold")
    return public


def _signing_available():
    try:
        return bool(signing.backend_available() and signing.signing_backend())
    except Refused:
        return False


def _identities(signers, human, registry, root, available):
    local = signers is None
    pairs = ["agent:local", "host:local"] if local else list(signers.items() if isinstance(signers, dict) else signers)
    _check(len(pairs) == 2, "ITE-5 threshold")
    pairs = [(x, None) if isinstance(x, str) else x for x in pairs + ([human] if human is not None else [])]
    names = [name for name, _ in pairs]
    _principals(names)
    cls, encoding = signing.signing_backend() if available else (None, None)
    public, private = {}, {}
    for name, key in pairs:
        if available:
            key = cls.generate() if local and _MACHINE.fullmatch(name) else key
            _check(isinstance(key, cls), "Ed25519 signing key required")
            raw = key.public_key().public_bytes(encoding.Encoding.Raw, encoding.PublicFormat.Raw)
            public[name], private[name] = raw.hex(), key
        else:
            public[name] = registry[name] if registry is not None else None
    if root is not None and "signed" not in root:
        # Accept the ledger's compact principal -> public key (or key ID) pins.
        pins = root["keys"]
        for name in names:
            public[name] = public[name] or pins[name]
            _check(pins[name] in (public[name], _key_id(name, public[name])), "untrusted principal")
        root = None
    root = _make_root(public) if root is None else root
    pinned = _read_root(root)
    _check(all(n in pinned and (public[n] is None or pinned[n] == public[n]) for n in names), "untrusted signer")
    return names, private, root, pinned


def _statement(run_id, seal, lines_rec, root_hash, names, deferred, ci_hash):
    predicate = {"attributes": [{"attribute": "csl.ledger.closed", "target": seal}], "run_id": run_id,
                 "trusted_root_sha256": root_hash, "principals": names, "ci_provenance_sha256": ci_hash,
                 "ed25519": "deferred" if deferred else "signed", "lines_blake3": lines_rec["blake3"],
                 "lines_blake3_mode": lines_rec.get("blake3_mode", "direct")}
    return canonical({"_type": _STATEMENT, "predicateType": _SCAI, "predicate": predicate,
                      "subject": [{"name": _LINES, "digest": {"sha256": lines_rec["sha256"]}}]})


def _envelope(body, names, private):
    sigs = [{"keyid": name, "sig": _b64(private[name].sign(_pae(body))) if private else ""} for name in names]
    return {"payloadType": _PT, "payload": _b64(body), "signatures": sigs}


def _provenance(envelope, root_hash, public):
    hint = "+".join(["sha256:" + root_hash, *(_key_id(s["keyid"], public[s["keyid"]]) for s in envelope["signatures"])])
    material = {"publicKey": {"hint": hint}, "tlogEntries": [], "timestampVerificationData": {"rfc3161Timestamps": []}}
    return {"mediaType": _MEDIA, "verificationMaterial": material, "dsseEnvelope": envelope}


def _verify_dsse(envelope, public, registry, available, *, ci=False, allow_unsigned=False, _internal=False):
    _check(envelope.keys() == {"payloadType", "payload", "signatures"} and envelope["payloadType"] == _PT
           and isinstance(envelope["signatures"], list), "DSSE envelope")
    body, sigs = _payload(_decode(envelope["payload"])), envelope["signatures"]
    names = [s["keyid"] for s in sigs]
    _check(names and all(_MACHINE.fullmatch(p) for p in names), "CI principal") if ci else _principals(names)
    _check(len({_key_id(name, public[name]) for name in names}) == len(names), "distinct keys required")
    deferred = not any(s["sig"] for s in sigs)
    (available and not deferred) or _check(
        (_internal and not (ci and deferred)) or (not ci and allow_unsigned is True and registry is None),
        "unsigned DSSE" if deferred else "Ed25519 verification unavailable")
    message = _pae(body)
    for name, sig in zip(names, sigs):
        key = public[name]
        registry is None or _check(key is not None and registry[name] == key, "registry pin mismatch")
        _check(sig.keys() == {"keyid", "sig"}, "signature fields")
        raw = _decode(sig["sig"])
        _check(len(raw) == (0 if deferred else 64) and (deferred or key is not None), "signature encoding")
        not (available and not deferred) or _check(signing.verify(key, raw.hex(), message), "Ed25519 signature")
    return body, names, deferred


def _verify_evidence(files, manifest, seal, registry, allow_unsigned, _allow_unverified=False):
    root_hash, public = manifest["trusted_root_sha256"], _read_root(parse(files[_ROOT]))
    available, (envelope, bundle) = signing.backend_available(), (parse(files[_ITE]), parse(files[_PROVENANCE]))
    evidence = bundle["dsseEnvelope"]
    body, names, deferred = _verify_dsse(envelope, public, registry, available, _internal=_allow_unverified,
                                         allow_unsigned=evidence == envelope and allow_unsigned)
    _check(bundle == _provenance(evidence, root_hash, public), "Sigstore v0.3 material")
    ci_hash = None
    if evidence != envelope:
        ci_body, _, _ = _verify_dsse(evidence, public, registry, available, ci=True, _internal=_allow_unverified)
        statement = json.loads(ci_body)
        _check(statement["_type"] == _STATEMENT and statement["subject"] and statement["predicateType"]
               and isinstance(statement["predicate"], dict), "CI statement")
        ci_hash = _sha(files[_PROVENANCE])
    expected = _statement(manifest["run_id"], seal, manifest["files"][_LINES], root_hash, names, deferred, ci_hash)
    _check(body == expected, "closing statement")
    verified = available and not deferred
    return {"principals": names, "ed25519_verified": verified, "deferred": deferred,
            "ci_provenance": ci_hash is not None, "externally_pinned": registry is not None,
            "skip_reason": None if verified else "Ed25519 skipped: unsigned or cryptography unavailable"}


def _manifest(run_id, files, lines_rec):
    entries = _metadata({name: data for name, data in files.items() if name != _LINES}) | {_LINES: lines_rec}
    return canonical({"run_id": run_id, "trusted_root_sha256": entries[_ROOT]["sha256"], "files": entries})


def _assemble(run_id, events, signers, registry, root, provenance, human):
    names, private, root, public = _identities(signers, human, registry, root, _signing_available())
    data, root_data = _event_data(events, run_id), canonical(root)
    lines_rec = _with_blake3(lambda d: _file_record(data, d))
    seal, root_hash = _seal(data, lines_rec["sha256"]), _sha(root_data)
    ci_data = canonical(provenance) if provenance is not None else None
    ci_hash = _sha(ci_data) if ci_data is not None else None
    envelope = _envelope(_statement(run_id, seal, lines_rec, root_hash, names, not private, ci_hash), names, private)
    files = {_LINES: data, _ROOT: root_data, _SEAL: canonical(seal), _ITE: canonical(envelope),
             _EU: canonical(_transparency(run_id)),
             _PROVENANCE: ci_data if ci_data is not None else canonical(_provenance(envelope, root_hash, public))}
    return files | {_MANIFEST: _manifest(run_id, files, lines_rec)}


def _validate_run(run_id):
    _check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id) and not run_id.endswith("."), "run ID")


def export_bundle(run_id, out_dir, *, events=None, signers=None, key_registry=None, trusted_root=None,
                  provenance_bundle=None, human_cosigner=None, export_hook=None) -> Path:
    """Publish a checked snapshot. Without supplied keys, sign locally if possible."""
    with _offline_egress_guard(), _checked_format():
        _validate_run(run_id)
        base = Path(out_dir)
        _check(not _linked(base), "linked output directory")
        base.mkdir(parents=True, exist_ok=True)
        target = base / ("compliance-" + run_id)
        _check(not os.path.lexists(target), "bundle already exists")
        stage = Path(tempfile.mkdtemp(prefix=".compliance-", dir=base))
        try:
            files = _assemble(run_id, events, signers, key_registry, trusted_root, provenance_bundle, human_cosigner)
            for name, data in files.items():
                with (stage / name).open("xb") as stream:
                    stream.write(data)
            export_hook and export_hook()
            unavailable = not _signing_available()
            _verify_dir(stage, key_registry=key_registry, enforce_slo=False,
                        allow_unsigned=unavailable, _allow_unverified=unavailable)
            _check(not os.path.lexists(target), "bundle already exists")
            try:
                os.rename(stage, target)
            except OSError as exc:
                if (isinstance(exc, FileExistsError) or exc.errno in (errno.EEXIST, errno.ENOTEMPTY)
                        or os.path.lexists(target)):
                    raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "bundle already exists") from None
                raise
        except BaseException:
            stage.unlink() if stage.is_symlink() else (os.path.lexists(stage) and shutil.rmtree(stage))
            raise
        return target


def _linked(path):
    return path.is_symlink() or (os.name == "nt" and os.path.isjunction(path))


@contextmanager
def _directory(folder):
    _check(not _linked(folder), "linked bundle directory")
    before = folder.lstat()
    _check(stat.S_ISDIR(before.st_mode), "expected bundle directory")
    fd = None
    try:
        if os.name == "posix":
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
            _check(os.path.samestat(before, os.fstat(fd)), "bundle directory changed")
        yield fd
        _check(os.path.samestat(before, folder.lstat()) and not _linked(folder), "bundle directory changed")
    finally:
        fd is None or os.close(fd)


def _read_files(folder):
    try:
        with _directory(folder) as fd:
            def opener(path, flags):
                return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=fd)

            with os.scandir(folder if fd is None else fd) as entries:
                names = {entry.name for entry in entries}
            _check(names == {*_FILES, _MANIFEST}, "bundle contents")
            files = {}
            for name in names:
                path = folder / name if fd is None else name
                before = os.stat(path, dir_fd=fd, follow_symlinks=False)
                _check(stat.S_ISREG(before.st_mode), "expected regular files")
                with open(path, "rb", opener=opener) as stream:
                    current = os.fstat(stream.fileno())
                    _check(stat.S_ISREG(current.st_mode) and os.path.samestat(before, current), "bundle file changed")
                    files[name] = stream.read()
            return files
    except OSError:
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "unreadable bundle") from None


def _clock_val(clock):
    val = clock()
    _check(type(val) in (int, float) and math.isfinite(val), "invalid verification clock")
    return val


def _verify_dir(bundle_dir, *, key_registry=None, max_ms_per_10k=500.0, clock=time.perf_counter,
                verify_hook=None, enforce_slo=True, allow_unsigned=False, _allow_unverified=False) -> dict:
    with _offline_egress_guard(), _checked_format():
        _check(type(max_ms_per_10k) in (int, float) and math.isfinite(max_ms_per_10k) and max_ms_per_10k > 0,
               "invalid SLO budget")
        verify_hook and verify_hook()
        files = _read_files(Path(bundle_dir))
        start = _clock_val(clock)
        manifest = parse(files[_MANIFEST])
        run_id = manifest["run_id"]
        _validate_run(run_id)
        _check(files[_MANIFEST] == canonical(manifest) and manifest.keys() == {"run_id", "trusted_root_sha256", "files"}
               and manifest["trusted_root_sha256"] == _sha(files[_ROOT])
               and manifest["files"].keys() == set(_FILES), "manifest structure or root")
        blake3_verified = _with_blake3(lambda digest: _verify_records(files, manifest["files"], digest))
        _check(files[_EU] == canonical(_transparency(run_id)), "Art. 50 transparency")
        seal = _seal(files[_LINES], manifest["files"][_LINES]["sha256"])
        _check(files[_SEAL] == canonical(seal), "ordered line seal")
        result = _verify_evidence(files, manifest, seal, key_registry, allow_unsigned, _allow_unverified)
        elapsed = (_clock_val(clock) - start) * 1000
        budget = max_ms_per_10k * max(1, seal["line_count"] / 10000)
        _check(math.isfinite(elapsed) and elapsed >= 0 and math.isfinite(budget), "invalid verification timing")
        if enforce_slo and elapsed > budget:
            raise ComplianceExportError(E_COMPLIANCE_VERIFY_SLOW, f"{elapsed:.3f} ms exceeds {budget:.3f} ms")
        return dict(result, ok=True, run_id=run_id, elapsed_ms=elapsed,
                    line_count=seal["line_count"], seal=seal["seal"], blake3_verified=blake3_verified)


def verify_bundle(bundle_dir, *, key_registry=None, max_ms_per_10k=500.0, clock=time.perf_counter,
                  verify_hook=None, allow_unsigned=False) -> dict:
    """Verify the snapshot. Explicit unsigned opt-in applies only to unpinned, local evidence."""
    return _verify_dir(bundle_dir, key_registry=key_registry, max_ms_per_10k=max_ms_per_10k,
                       clock=clock, verify_hook=verify_hook, allow_unsigned=allow_unsigned)
