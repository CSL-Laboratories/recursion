"""Canonical wire encoding and strict decoding for the Plane B ledger."""
import json

# A line is the envelope and the fields around it. A seal line is far shorter.
_MAX_ENVELOPE, _MAX_LINE = 262144, 262144 + 4096
_ENTRY_KEYS = {"kind", "seq", "prev_sha256", "created_ms", "dsse"}
_ENTRY_LINE = b'{"created_ms":%d,"dsse":%s,"kind":"entry","prev_sha256":"%s","seq":%d}\n'
_ENVELOPE_KEYS, _SIG_KEYS = {"payloadType", "payload", "signatures"}, {"keyid", "sig"}
_SEAL_KEYS = {"kind", "seal_seq", "first_seq", "last_seq", "line_count", "lines_sha256", "bundle_v03"}
_BUNDLE_KEYS = {"mediaType", "verificationMaterial", "dsseEnvelope"}
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
_ESCAPES = tuple(map(chr, range(32))) + ('"', "\\", "\x7f")


def unpack(envelope, expected_type, has_keys, sig_keys, shape_error):
    # Read each field once: the caller can change its containers between a check and a use.
    payload_type, text, sigs = envelope["payloadType"], envelope["payload"], envelope["signatures"]
    if (type(payload_type) is not str or payload_type != expected_type or type(text) is not str
            or not isinstance(sigs, list) or len(sigs := list(sigs)) != 2):
        return None
    (a, sa), (b, sb) = [(sig["keyid"], sig["sig"]) if has_keys(sig, sig_keys) else (None, None)
                        for sig in sigs]
    if type(a) is not str or type(sa) is not str or type(b) is not str or type(sb) is not str:
        raise shape_error("unexpected signature keys")
    return text, a, sa, b, sb


def decode(text, b64, b64decode, strict):
    if strict is None:
        raw = b64decode(text, validate=True)
        return None if b64(raw) != text else raw
    raw = strict(text, strict_mode=True)
    # Strict decoding still permits extra padding and nonzero unused bits in the last sextet.
    tail = len(raw) % 3
    if (len(text) != (len(raw) + 2) // 3 * 4 or tail == 1 and text[-3] not in "AQgw"
            or tail == 2 and text[-2] not in "AEIMQUYcgkosw048"):
        return None
    return raw


def encode(value, encoder, escapes, envelope_keys, dumps, original_dumps, os):
    if dumps is not original_dumps:
        return dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    fields = value.copy() if type(value) is dict and len(value) == 3 else None
    if fields:
        # Small envelopes cost less to encode locally than to dispatch.
        for key, item in fields.items():
            if type(key) is str and key == "payload" and type(item) is str and len(item) < 2048:
                return encoder.encode(value).encode("ascii")
    if os.environ.get("RECURSION_NATIVE", "").strip() != "0":
        from recursion_core.plugin_security import _native_dispatch as nd
        native = nd.impl("jcs_canonicalize")
        if native is not nd._canonicalize:
            try:
                # V0 agrees on its domain except for DEL. Wider integers, floats,
                # Unicode and values beyond native limits still belong to json.
                raw = native(value, profile=nd.V0)
                if type(raw) is bytes and raw:
                    return raw.replace(b"\x7f", b"\\u007f")
            except Exception as err:
                if not str(getattr(err, "code", "")).startswith("E_JCS_"):
                    raise
    if fields and all(type(k) is str for k in fields) and fields.keys() == envelope_keys:
        text = fields.pop("payload")
        if type(text) is str and text.isascii() and not any(c in text for c in escapes):
            # "payload" sorts first. Avoid escaping a large verbatim string character by character.
            rest = encoder.encode(fields)[1:].encode("ascii")
            return b"".join((b'{"payload":"', text.encode("ascii"), b'",', rest))
    return encoder.encode(value).encode("ascii")


def statement(target, predicate, encode, encoder, json_module):
    digest = target["lines_sha256"]
    if encoder is not None and type(digest) is str and type(predicate) is str:
        # The statement has three variable JSON values. Quote both strings even for non-hex inputs.
        quote = json_module.encoder.encode_basestring_ascii
        return ('{"_type":"https://in-toto.io/Statement/v1","predicate":{"attributes":['
                '{"attribute":"csl.ledger.closed","target":%s}]},"predicateType":%s,"subject":['
                '{"digest":{"sha256":%s},"name":"ledger.intoto.jsonl"}]}'
                % (encoder.encode(target), quote(predicate), quote(digest))).encode("ascii")
    return encode({"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate,
                   "subject": [{"name": "ledger.intoto.jsonl", "digest": {"sha256": digest}}],
                   "predicate": {"attributes": [{"attribute": "csl.ledger.closed", "target": target}]}})


def entry_line(ts, seq, prev, envelope, encoded, encode, template):
    # Seven members in a verified envelope. Duplicate names can coalesce on json.loads.
    if template is not None and encoded.count(b'":') == 7:
        return template % (ts, encoded, prev.hex().encode("ascii"), seq)
    return encode(dict(kind="entry", seq=seq, prev_sha256=prev.hex(), created_ms=ts, dsse=envelope)) + b"\n"


def check_entry(row, raw, seq, prev, entry, encode, template):
    # true and 1.0 equal the index's 1, so check the timestamp type separately.
    ts = row["created_ms"]
    if row["prev_sha256"] != prev.hex():
        return ts, None, True
    if type(ts) is not int or template is None:
        return ts, None, encode(row) + b"\n" != raw or type(ts) is not int
    encoded = encode(row["dsse"])
    if len(entry) == 8 and encoded == entry[3]:  # Drop the copy before decoding the payload.
        encoded = entry[3]
    return ts, encoded, template % (ts, encoded, prev.hex().encode("ascii"), seq) != raw


def read_row(raw, decoder, hook, loads, original_loads):
    if loads is original_loads and decoder.object_pairs_hook is hook and raw.startswith(b'{"'):
        return decoder.decode(raw.decode("utf-8", "surrogatepass"))
    return loads(raw, object_pairs_hook=hook)
