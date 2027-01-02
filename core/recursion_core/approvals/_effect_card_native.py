"""Card-specific checks shared by the RFC 8785 encoders and the signed-card reader."""

import functools
import json
import os
import re

_ENCODE = json.JSONEncoder(ensure_ascii=False, allow_nan=False, check_circular=False,
                           separators=(",", ":"), sort_keys=True).encode
KEY_ALGS = ("ed25519", "p256", "ml-dsa-65")
_ASTRAL = re.compile(r"[\U00010000-\U0010ffff]").search
# A fraction or exponent must end at a token boundary. Digest strings often contain "1e".
float_candidate = re.compile(rb"[.eE][+-]?[0-9]+(?=[,}\]\s]|$)").search


def checked_copy(value, remaining, limit, check, astral):
    """Validate in insertion order. Neither encoder may reread a mutable caller container."""
    if remaining < 0:
        check(False)
    kind = type(value)
    if kind is str or value is None or kind is bool:
        return value
    if kind is int:
        if abs(value) > limit:
            check(False, "E_CARD_INT_RANGE")
        return value
    if kind is list:
        return [checked_copy(item, remaining - 1, limit, check, astral) for item in value]
    if kind is dict:
        result = {}
        for key, item in value.items():
            if type(key) is not str:
                check(False)
            if not key.isascii() and _ASTRAL(key):
                astral[0] = True
            result[key] = checked_copy(item, remaining - 1, limit, check, astral)
        return result
    check(False)


def encode(value, depth, limit, check, text_of):
    astral = [False]
    private = checked_copy(value, depth, limit, check, astral)
    if os.environ.get("RECURSION_NATIVE", "").strip() != "0":
        from recursion_core.plugin_security import _native_dispatch as dispatch

        op = dispatch.impl("jcs_canonicalize")
        if op is not dispatch._canonicalize:
            try:
                raw = op(private, profile=dispatch.RFC)
            except (ValueError, dispatch.NativeDispatchError) as exc:
                # Cards cap the reader only. The wheel also caps encoded bytes and sort work.
                if getattr(exc, "code", None) not in ("E_JCS_SIZE", "E_JCS_LONE_SURROGATE"):
                    raise
            else:
                check(type(raw) is bytes)
                return raw
    # Code point order agrees with UTF-16 order for BMP keys. Encoding rejects lone surrogates.
    text = text_of(private) if astral[0] else _ENCODE(private)
    del private
    return text.encode("utf-8")


@functools.lru_cache(maxsize=32)
def field_sets(fields, optional):
    required = frozenset(fields.split())
    return required, required.union(optional.split())


def check_fields(d, _closed, _check, _match, action, sha, u64_max):
    e, gate, prose, binding = d["effect"], d["gate"], d["prose"], d["binding"]
    _closed(e, "action target params params_digest call_digest reversible")
    _match(action, e["action"])
    _check(type(e["params"]) is dict and type(e["reversible"]) is bool)
    target = e["target"]
    _closed(target, "kind ref", "oid")
    _check(target["kind"] in ("file", "dir", "branch", "commit", "url", "process", "window", "credential"))
    _check(type(target["ref"]) is str and len(target["ref"]) <= 4096)
    if target.get("oid") is not None: _match("[0-9a-f]{40}|[0-9a-f]{64}", target["oid"])
    _closed(gate, "kind risk")
    _check(gate["kind"] in ("security", "merge", "filesystem", "network", "process", "cua", "credential", "other"))
    _check(gate["risk"] in ("low", "medium", "high", "critical"))
    _closed(prose, "policy line_count digest", "lines")
    _check(prose["policy"] in ("collapsed", "redacted", "shown") and type(prose["line_count"]) is int)
    lines = prose.get("lines", [])
    _check(type(lines) is list and all(type(s) is str and len(s) <= 400 for s in lines))
    _closed(binding, "session_id branch_id fork_nonce epoch_id verdict_binding_digest")
    _match("[0-9a-f]{32}", binding["fork_nonce"])
    for v in (d["card_id"], binding["session_id"], binding["branch_id"], binding["epoch_id"]):
        _match("0|[1-9][0-9]{0,19}", v); _check(int(v) <= u64_max)
    for v in (d["card_digest"], e["params_digest"], e["call_digest"], prose["digest"], binding["verdict_binding_digest"]):
        _match(sha, v)
    assumptions = d["plan_assumptions"]
    _check(type(assumptions) is list and len(assumptions) <= 32)
    for item in assumptions:
        _closed(item, "id code subject expected check_id status")
        _match("A[0-9]{1,2}", item["id"]); _match("[A-Z][A-Z0-9_]{2,47}", item["code"])
        _match(r"[a-z]+:\S{1,511}", item["subject"]); _match(action, item["check_id"])
        v = item["expected"]
        _check(v is None or type(v) is int or type(v) is bool or type(v) is str and len(v) <= 256)
        _check(item["status"] in ("unchecked", "held", "violated"))
    _check(type(d["signatures"]) is list and 1 <= len(d["signatures"]) <= 2)
    for sig in d["signatures"]:
        _closed(sig, "principal_id key_alg sig_b64u")
        _check(type(sig["principal_id"]) is str and sig["key_alg"] in KEY_ALGS)
        _match("[A-Za-z0-9_-]{86,4500}", sig["sig_b64u"])


def check_constraints(d, validator, check):
    if validator is not None:
        for err in validator.iter_errors(d):
            # Defer conditional prose policy failures until after authentication.
            check(err.absolute_schema_path[0] == "allOf" or
                  (tuple(err.absolute_path) in (("prose", "lines"), ("prose", "line_count")) and
                   err.validator in ("maxItems", "minimum", "maximum")))
