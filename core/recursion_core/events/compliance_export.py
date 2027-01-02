"""Offline compliance bundles with optional external principal -> public key pins."""
from __future__ import annotations

import base64, contextvars, errno, hashlib, json, os, re, shutil, socket, stat, struct, sys, tempfile, threading, time
from collections import OrderedDict, abc
from contextlib import contextmanager, suppress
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
_FRAME, _PURE_LIMIT = 1 << 20, 65536
_lock, _egress_tls = threading.Lock(), threading.local()
_egress_scopes = contextvars.ContextVar("_csl_compliance_egress_scopes", default=())
_audit_installed, _users = False, 0
_REAL_SOCKET, _MISSING = socket.socket, object()
_SOCKET_METHODS = ("send", "sendall", "sendto", "sendmsg", "sendfile", "connect", "connect_ex")
_SOCKET_APIS = ("socket", "create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex",
                "gethostbyaddr", "getfqdn", "getnameinfo", "socketpair")


class ComplianceExportError(RuntimeError):
    def __init__(self, code, detail):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


def _check(ok, detail):
    if not ok:
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, detail)


class _GuardScope:
    active = True


def _scopes():
    return _egress_scopes.get() + getattr(_egress_tls, "scopes", ())


def _is_guarded():
    return any(scope.active for scope in _scopes())


def _inherit(start):
    def launch(thread, *args, **kwargs):
        scopes = tuple(dict.fromkeys(s for s in _scopes() if s.active))
        if not scopes:
            return start(thread, *args, **kwargs)
        run = thread.run

        def child():
            _egress_tls.scopes = scopes
            thread.run = run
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
            _saved_methods = {n: vars(_REAL_SOCKET).get(n, _MISSING) for n in _SOCKET_METHODS if hasattr(_REAL_SOCKET, n)}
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
        scope.active = False
        _egress_tls.scopes = previous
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

    def rotate(x, bits):
        return (x >> bits) | ((x << (32 - bits)) & mask)

    for _ in range(7):
        for i, (a, b, c, d) in enumerate(_MIX):
            v[a] = (v[a] + v[b] + words[2 * i]) & mask
            v[d] = rotate(v[d] ^ v[a], 16)
            v[c] = (v[c] + v[d]) & mask
            v[b] = rotate(v[b] ^ v[c], 12)
            v[a] = (v[a] + v[b] + words[2 * i + 1]) & mask
            v[d] = rotate(v[d] ^ v[a], 8)
            v[c] = (v[c] + v[d]) & mask
            v[b] = rotate(v[b] ^ v[c], 7)
        words = [words[n] for n in _PERM]
    return [v[n] ^ v[n + 8] for n in range(8)]


def _tree(data, counter, output):
    if len(data) > 1024:
        split = 1 << ((len(data) - 1).bit_length() - 1)
        left = _tree(data[:split], counter, 0)
        right = _tree(data[split:], counter + split // 1024, 0)
        return _compress(_IV, left + right, 0, 64, _PARENT | output)
    chain = _IV
    for pos in range(0, max(1, len(data)), 64):
        block = data[pos:pos + 64]
        flags = (0 if pos else _START) | (_END | output if pos + 64 >= len(data) else 0)
        chain = _compress(chain, struct.unpack("<16I", block.ljust(64, b"\0")), counter, len(block), flags)
    return chain


def _sha(data):
    return hashlib.sha256(data).hexdigest()


# Reuse work across assembly, staged verification and later offline reads.
# Keys are digests computed over the actual bytes. Neither cache retains event
# data or accepts a digest supplied by a manifest or a caller.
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
        if len(cache) > 16:
            cache.popitem(last=False)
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
    item = {"sha256": sha, "size_bytes": len(data), "blake3": _blake3(data, digest, sha)}
    if item["blake3"] is None:
        item["blake3_mode"] = "deferred_native_required"
    elif len(data) > _FRAME:
        item["blake3_mode"] = "chunked_1m"
    return item


def _with_blake3(operation):
    # Keep the manifest's 64 KiB Python hashing budget even when dispatch
    # can compute larger digests without an accelerator.
    try:
        return operation(_native_dispatch.accelerated_blake3())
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
        sha = _sha(data)
        _check(type(entry["size_bytes"]) is int and entry["size_bytes"] == len(data)
               and entry["sha256"] == sha, "manifest size or SHA-256")
        value, mode = entry["blake3"], entry.get("blake3_mode")
        if mode == "deferred_native_required":
            _check(entry.keys() == fields | {"blake3_mode"} and len(data) > _PURE_LIMIT
                   and value is None, "invalid deferred BLAKE3")
            verified = False
            continue
        if len(data) > _FRAME:
            _check(entry.keys() == fields | {"blake3_mode"} and mode == "chunked_1m", "BLAKE3 frame mode")
        else:
            _check(entry.keys() == fields, "direct BLAKE3 fields")
        _check(re.fullmatch(r"[0-9a-f]{64}", value), "BLAKE3 encoding")
        expected = _blake3(data, digest, sha)
        _check(expected is None or value == expected, "BLAKE3 digest")
        verified = verified and expected is not None
    return verified


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _decode(text):
    raw = base64.b64decode(text, validate=True)
    _check(_b64(raw) == text, "noncanonical base64")
    return raw


def _payload(raw):
    # Signatures are binary. Only the statement body is JSON text.
    _check(raw and b"\0" not in raw and b"\\u0000" not in raw, "invalid DSSE payload")
    return raw


def _pae(body):
    return b"DSSEv1 %d %b %d %b" % (len(_PT), _PT.encode("ascii"), len(body), body)


def _compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _line(event, run_id):
    if isinstance(event, dict) and "payloadType" in event:
        return _compact(event) + b"\n"
    raw = _compact(event)
    subject = {"name": run_id, "digest": {"sha256": _sha(raw)}}
    statement = dict(_type=_STATEMENT, subject=[subject], predicateType="urn:csl:event:v1", predicate=json.loads(raw))
    return _compact({"payloadType": _PT, "payload": _b64(_compact(statement)), "signatures": []}) + b"\n"


def _event_list(events):
    # Iterating one event or one text yields its keys or characters: a seal over those would attest to nothing.
    _check(not isinstance(events, (abc.Mapping, str, bytes, bytearray, memoryview)), "events must be a sequence")
    return events


def _event_data(events, run_id):
    try:
        return b"".join(_line(event, run_id) for event in (() if events is None else _event_list(events)))
    except ComplianceExportError:
        raise
    except Exception:
        raise ComplianceExportError(E_COMPLIANCE_SEAL_MISMATCH, "invalid event data") from None


# A 64-byte signature encodes to 85 full base64 digits and two significant
# bits in the final digit. Other DSSE key or signature forms use the parser.
_SIG = rb'\{"keyid":"[a-zA-Z0-9:._-]+","sig":"[a-zA-Z0-9+/]{85}[AQgw]=="\}'
_KEY_ID = re.compile(rb'"keyid":"([a-zA-Z0-9:._-]+)"')
_FRAME_RE = re.compile(
    rb'\{"payload":"([A-Za-z0-9+/]+={0,2})","payloadType":"' + re.escape(_PT.encode("ascii"))
    + rb'","signatures":\[(?:' + _SIG + rb'(?:,' + _SIG + rb')*)?\]\}\n')


def _validate_line(line):
    # Recognize the exact compact frame without allocating a JSON object
    # per event. The aggregate seal authenticates all enclosed signatures.
    if match := _FRAME_RE.fullmatch(line):
        field = match[1]
        # The pattern already checks the alphabet and position of padding.
        # Require full quartets and zero unused bits in the final digit.
        _check(len(field) % 4 == 0, "invalid DSSE payload length")
        if field.endswith(b"=="):
            _check(field[-3] in b"AQgw", "invalid DSSE padding")
        elif field.endswith(b"="):
            _check(field[-2] in b"AEIMQUYcgkosw048", "invalid DSSE padding")
        _payload(base64.b64decode(field, validate=True))
        if b'},{"keyid":' in line:
            ids = _KEY_ID.findall(line)
            _check(len(ids) == len(set(ids)), "duplicate DSSE key")
        return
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


def _try_native_seal(data):
    # Bundle hashing warms dispatch. Keep standalone seals free of cold imports.
    if _native_dispatch._native.MODULE not in sys.modules and _native_dispatch._CACHE[0] is None:
        return None
    try:
        scan = _native_dispatch.impl("compliance_seal_jsonl")
    except _native_dispatch.NativeDispatchError as exc:
        if exc.code not in ("E_NATIVE_REQUIRED", _native_dispatch.E_NATIVE_UNAVAILABLE):
            raise
        return None
    # Skip the compact Python oracle when we already need the full parser.
    if scan is _native_dispatch._compliance_seal_jsonl or (result := scan(data)) is None:
        return None
    count, first, last, seal = result
    return dict(line_count=count, first_digest=first, last_digest=last, predicateType=_SCAI, seal=seal)


def _compute_seal(data):
    if type(data) is bytes and len(data) >= 4096 and os.environ.get("RECURSION_NATIVE", "").strip() != "0":
        if (summary := _try_native_seal(data)) is not None:
            return summary
    return _compute_seal_py(data)


def _compute_seal_py(data, *, compact_only=False):
    # The LF is part of the sealed bytes. Validate each DSSE frame, but only
    # the aggregate needs threshold signature verification.
    _check(b"\r" not in data and b"\0" not in data, "invalid JSONL framing")
    if not isinstance(data, (bytes, bytearray)):
        # Preserve the original missing-attribute error for memoryview.
        getattr(data, "split")
    # Like built-in split, scan the underlying buffer even if a subclass
    # overrides count, find, slicing or truth testing.
    buffer = bytearray if isinstance(data, bytearray) else bytes
    _check(not buffer.__len__(data) or buffer.endswith(data, b"\n"), "missing final LF")
    count = buffer.count(data, b"\n")
    get_slice = buffer.__getitem__
    first = last = None
    if count:
        first = last = _sha(get_slice(data, slice(buffer.find(data, b"\n") + 1)))
        if count > 1:
            last = _sha(get_slice(data, slice(buffer.rfind(data, b"\n", 0, -1) + 1, None)))
    summary = {"line_count": count, "first_digest": first, "last_digest": last}

    # ordered_line_digests sorts last. Hex digests need no JSON escaping.
    seal = hashlib.sha256(_compact(summary)[:-1] + b',"ordered_line_digests":[')
    start, last_index = 0, count - 1
    for i in range(count):
        end = buffer.find(data, b"\n", start) + 1
        line = get_slice(data, slice(start, end))
        # Mirror the native recognizer's fixed scratch space for key IDs.
        if compact_only and (not _FRAME_RE.fullmatch(line) or line.count(b'"keyid":') > 64):
            return None
        _validate_line(line)
        digest = first if i == 0 else last if i == last_index else _sha(line)
        seal.update((b',"' if i else b'"') + digest.encode("ascii") + b'"')
        start = end
    seal.update(b"]}")
    return dict(summary, predicateType=_SCAI, seal=seal.hexdigest())


def _seal(data):
    # Only immutable bytes are admissible as a snapshot. Never expose the
    # cached summary itself to callers. Every field is a scalar.
    _check(type(data) is bytes, "expected immutable attestations")
    return dict(_cached(_line_summaries, _sha(data), lambda: _compute_seal(data)))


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
    signed = {"_type": "root", "version": 1, "spec_version": "1.0.31", "keys": keys}
    return {"signed": dict(signed, roles={"root": {"threshold": 2, "keyids": ids}}), "signatures": []}


def _read_root(root):
    meta = root["signed"]
    _check(meta["_type"] == "root" and type(meta["version"]) is int and meta["version"] >= 1
           and meta["spec_version"].startswith("1.") and isinstance(root["signatures"], list), "root metadata")
    public, machines = {}, set()
    for kid, entry in meta["keys"].items():
        name, value = entry["principal"], entry["keyval"]["public"]
        _check(entry["keytype"] == entry["scheme"] == "ed25519" and name not in public
               and kid == _key_id(name, value), "invalid key binding")
        if _MACHINE.fullmatch(name):
            machines.add(kid)
        else:
            _check(_HUMAN.fullmatch(name), "invalid principal")
        public[name] = value
    role = meta["roles"]["root"]
    _check(role["threshold"] == 2 and len(machines) >= 2 and set(role["keyids"]) == machines
           and len(role["keyids"]) == len(machines), "root threshold")
    return public


def _signing_available():
    available = signing.backend_available()  # A refusal here is an error. It never means "leave it unsigned".
    with suppress(Refused):
        return available and signing.signing_backend() is not None
    return False


def _identities(signers, human, registry, root, available):
    local = signers is None
    pairs = ["agent:local", "host:local"] if local else list(signers.items() if isinstance(signers, dict) else signers)
    _check(len(pairs) == 2, "ITE-5 threshold")
    if human is not None:
        pairs.append(human)
    pairs = [(item, None) if isinstance(item, str) else item for item in pairs]
    names = [name for name, _ in pairs]
    _principals(names)
    if available:
        cls, encoding = signing.signing_backend()
    public, private = {}, {}
    for name, key in pairs:
        if available:
            if local and _MACHINE.fullmatch(name):
                key = cls.generate()
            _check(isinstance(key, cls), "Ed25519 signing key required")
            raw = key.public_key().public_bytes(encoding.Encoding.Raw, encoding.PublicFormat.Raw)
            public[name], private[name] = raw.hex(), key
        else:
            public[name] = registry[name] if registry is not None else None
    if root is not None and "signed" not in root:
        # Accept the ledger's compact principal -> public key (or key ID) pins.
        pins = root["keys"]
        for name in names:
            if public[name] is None:
                public[name] = pins[name]
            _check(pins[name] in (public[name], _key_id(name, public[name])), "untrusted principal")
        root = None
    root = _make_root(public) if root is None else root
    pinned = _read_root(root)
    for name in names:
        _check(name in pinned and (public[name] is None or pinned[name] == public[name]), "untrusted signer")
    return names, private, root, pinned


def _statement(run_id, seal, lines_rec, root_hash, names, deferred, ci_hash):
    predicate = {"attributes": [{"attribute": "csl.ledger.closed", "target": seal}],
                 "run_id": run_id, "trusted_root_sha256": root_hash, "principals": names,
                 "ed25519": "deferred" if deferred else "signed", "ci_provenance_sha256": ci_hash,
                 "lines_blake3": lines_rec["blake3"], "lines_blake3_mode": lines_rec.get("blake3_mode", "direct")}
    return canonical({"_type": _STATEMENT, "predicateType": _SCAI, "predicate": predicate,
                      "subject": [{"name": _LINES, "digest": {"sha256": lines_rec["sha256"]}}]})


def _envelope(body, names, private):
    message = _pae(body)
    signatures = [{"keyid": name, "sig": _b64(private[name].sign(message)) if private else ""} for name in names]
    return {"payloadType": _PT, "payload": _b64(body), "signatures": signatures}


def _provenance(envelope, root_hash, public):
    ids = [_key_id(s["keyid"], public[s["keyid"]]) for s in envelope["signatures"]]
    hint = "+".join(["sha256:" + root_hash, *ids])
    material = {"publicKey": {"hint": hint}, "tlogEntries": [], "timestampVerificationData": {"rfc3161Timestamps": []}}
    return {"mediaType": _MEDIA, "verificationMaterial": material, "dsseEnvelope": envelope}


def _verify_dsse(envelope, public, registry, available, *, ci=False, allow_unsigned=False, _internal=False):
    _check(envelope.keys() == {"payloadType", "payload", "signatures"} and envelope["payloadType"] == _PT
           and isinstance(envelope["signatures"], list), "DSSE envelope")
    body, sigs = _payload(_decode(envelope["payload"])), envelope["signatures"]
    names = [s["keyid"] for s in sigs]
    if ci:
        _check(names and all(_MACHINE.fullmatch(p) for p in names), "CI principal")
    else:
        _principals(names)
    ids = {_key_id(name, public[name]) for name in names}
    _check(len(ids) == len(names), "distinct keys required")
    deferred = not any(s["sig"] for s in sigs)
    if not available or deferred:
        _check((_internal and not (ci and deferred)) or (not ci and allow_unsigned is True and registry is None),
               "unsigned DSSE" if deferred else "Ed25519 verification unavailable")
    message = _pae(body)
    for name, sig in zip(names, sigs):
        key = public[name]
        _check(registry is None or (key is not None and registry[name] == key), "registry pin mismatch")
        _check(sig.keys() == {"keyid", "sig"}, "signature fields")
        raw = _decode(sig["sig"])
        _check(len(raw) == (0 if deferred else 64) and (deferred or key is not None), "signature encoding")
        if available and not deferred:
            _check(signing.verify(key, raw.hex(), message), "Ed25519 signature")
    return body, names, deferred


def _unique_object(pairs):
    obj = dict(pairs)
    _check(len(obj) == len(pairs), "duplicate key")
    return obj


def _verify_evidence(files, manifest, seal, registry, allow_unsigned, *, _allow_unverified=False):
    root_hash, public = manifest["trusted_root_sha256"], _read_root(parse(files[_ROOT]))
    available = signing.backend_available()
    envelope, bundle = parse(files[_ITE]), parse(files[_PROVENANCE])
    evidence = bundle["dsseEnvelope"]
    body, names, deferred = _verify_dsse(envelope, public, registry, available, _internal=_allow_unverified,
                                         allow_unsigned=evidence == envelope and allow_unsigned)
    _check(bundle == _provenance(evidence, root_hash, public), "Sigstore v0.3 material")
    ci_hash = None
    if evidence != envelope:
        ci_body, _, _ = _verify_dsse(evidence, public, registry, available, ci=True, _internal=_allow_unverified)
        # A repeated key reads differently in another parser: the signers and this check must mean one statement.
        # int() refuses each constant the parser passes it: NaN, Infinity and -Infinity.
        statement = json.loads(ci_body, object_pairs_hook=_unique_object, parse_constant=int)
        _check(statement["_type"] == _STATEMENT and statement["subject"] and statement["predicateType"]
               and isinstance(statement["subject"], list) and isinstance(statement["predicateType"], str)
               and isinstance(statement["predicate"], dict), "CI statement")
        ci_hash = _sha(files[_PROVENANCE])
    expected = _statement(manifest["run_id"], seal, manifest["files"][_LINES], root_hash, names, deferred, ci_hash)
    _check(body == expected, "closing statement")
    verified = available and not deferred
    return {"principals": names, "ed25519_verified": verified, "deferred": deferred,
            "ci_provenance": ci_hash is not None, "externally_pinned": registry is not None,
            "skip_reason": None if verified else "Ed25519 skipped: unsigned or cryptography unavailable"}


def _manifest(run_id, files, lines_rec):
    entries = _metadata({name: data for name, data in files.items() if name != _LINES})
    entries[_LINES] = lines_rec
    return canonical({"run_id": run_id, "trusted_root_sha256": entries[_ROOT]["sha256"], "files": entries})


def _assemble(run_id, events, signers, registry, root, provenance, human):
    names, private, root, public = _identities(signers, human, registry, root, _signing_available())
    data, root_data = _event_data(events, run_id), canonical(root)
    lines_rec = _with_blake3(lambda d: _file_record(data, d))
    seal, root_hash = _seal(data), _sha(root_data)
    ci_data = canonical(provenance) if provenance is not None else None
    ci_hash = _sha(ci_data) if ci_data is not None else None
    body = _statement(run_id, seal, lines_rec, root_hash, names, not private, ci_hash)
    envelope = _envelope(body, names, private)
    files = {_LINES: data, _ROOT: root_data, _SEAL: canonical(seal), _ITE: canonical(envelope),
             _EU: canonical(_transparency(run_id)),
             _PROVENANCE: ci_data if ci_data is not None else canonical(_provenance(envelope, root_hash, public))}
    files[_MANIFEST] = _manifest(run_id, files, lines_rec)
    return files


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
            if export_hook is not None:
                export_hook()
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
            if stage.is_symlink():
                stage.unlink()
            elif os.path.lexists(stage):
                shutil.rmtree(stage)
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
        if fd is not None:
            os.close(fd)


def _read_files(folder):
    try:
        with _directory(folder) as fd:
            def opener(path, flags):
                flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                return os.open(path, flags, dir_fd=fd)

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


def _verify_dir(bundle_dir, *, key_registry=None, max_ms_per_10k=500.0, clock=time.perf_counter,
                verify_hook=None, enforce_slo=True, allow_unsigned=False, _allow_unverified=False) -> dict:
    with _offline_egress_guard(), _checked_format():
        if verify_hook is not None:
            verify_hook()
        files = _read_files(Path(bundle_dir))
        start = clock()
        manifest = parse(files[_MANIFEST])
        run_id = manifest["run_id"]
        _validate_run(run_id)
        _check(files[_MANIFEST] == canonical(manifest) and manifest.keys() == {"run_id", "trusted_root_sha256", "files"}
               and manifest["trusted_root_sha256"] == _sha(files[_ROOT])
               and manifest["files"].keys() == set(_FILES), "manifest structure or root")
        blake3_verified = _with_blake3(lambda digest: _verify_records(files, manifest["files"], digest))
        _check(files[_EU] == canonical(_transparency(run_id)), "Art. 50 transparency")
        seal = _seal(files[_LINES])
        _check(files[_SEAL] == canonical(seal), "ordered line seal")
        result = _verify_evidence(files, manifest, seal, key_registry, allow_unsigned, _allow_unverified=_allow_unverified)
        elapsed = (clock() - start) * 1000
        budget = max_ms_per_10k * max(1, seal["line_count"] / 10000)
        if enforce_slo and not elapsed <= budget:  # NaN, in the limit or from the clock, is not within budget.
            raise ComplianceExportError(E_COMPLIANCE_VERIFY_SLOW, f"{elapsed:.3f} ms exceeds {budget:.3f} ms")
        return dict(result, ok=True, run_id=run_id, elapsed_ms=elapsed,
                    line_count=seal["line_count"], seal=seal["seal"], blake3_verified=blake3_verified)


def verify_bundle(bundle_dir, *, key_registry=None, max_ms_per_10k=500.0, clock=time.perf_counter,
                  verify_hook=None, allow_unsigned=False) -> dict:
    """Verify the snapshot. Explicit unsigned opt-in applies only to unpinned, local evidence."""
    return _verify_dir(bundle_dir, key_registry=key_registry, max_ms_per_10k=max_ms_per_10k,
                       clock=clock, verify_hook=verify_hook, allow_unsigned=allow_unsigned)
