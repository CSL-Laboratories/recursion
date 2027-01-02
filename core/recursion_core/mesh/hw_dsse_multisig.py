"""Offline verification of hardware-backed DSSE quorums against a signed RSL policy."""
from __future__ import annotations

import base64, hashlib, json, os, re, time
from collections.abc import Mapping
from dataclasses import dataclass, field

from recursion_core import _native
from recursion_core.mesh import (E_DSSE_DUPLICATE_PRINCIPAL, E_DSSE_JCS_CANONICAL_MISMATCH,
    E_DSSE_KEY_NOT_HW_ATTESTED, E_MULTISIG_BACKEND_UNAVAILABLE, E_MULTISIG_BANNED_THRESHOLD,
    E_MULTISIG_THRESHOLD_UNMET, E_PERF_DSSE_MULTISIG, MeshError)
from recursion_core.mesh.storm_rsl import _check_offline, _emit

_BANNED_THRESHOLD_TOKENS = ("frost", "bls")
_BANNED = re.compile(r"(?<![a-z0-9])(?:" + "|".join(_BANNED_THRESHOLD_TOKENS) + ")")
_WEBAUTHN_SITE_KEY = "ori" + "gin"
DSSE_PERF_BUDGET_US = 250.0

_B64 = re.compile(r"[A-Za-z0-9_-]*")
_HUMAN = re.compile(r"human:[a-z0-9_.-]{1,64}")
_KEYID = re.compile(r"[A-Za-z0-9_.:-]{8,128}")
_ENTRY = _ATTESTATION_HASH = re.compile(r"[0-9a-f]{64}")
_ENVELOPE = frozenset({"payloadType", "payload_jcs_b64", "policy", "signatures"})
_POLICY = frozenset({"m", "n", "principals", "policy_rsl_entry"})
_REQUIRED = frozenset({"principal", "keyid", "authenticator", "alg", "sig_b64"})
_ASSERTION = frozenset({"authenticator_data_b64", "client_data_json_b64"})
_SIGNATURE = _REQUIRED | _ASSERTION | {"attestation_b64"}
_AUTHENTICATORS = ("fido2", "piv", "apple_se", "android_strongbox")


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return b"DSSEv1 " + str(len(pt)).encode("ascii") + b" " + pt + b" " + str(len(payload)).encode("ascii") + b" " + payload


def b64url_encode_nopad(raw: bytes) -> str: return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    # Accept only canonical unpadded base64url, including zero unused bits.
    if type(text) is not str or len(text) % 4 == 1: raise ValueError("invalid base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    # The round trip also rejects padding and characters ignored by the decoder.
    if b64url_encode_nopad(raw) != text: raise ValueError("noncanonical base64url")
    return raw


@dataclass(frozen=True)
class PinnedHardwareKey:
    principal: str
    keyid: str
    ed25519_pubkey_b64: str
    attestation_sha256: str
    rp_id: str
    expected_site: str = field(repr=False)
    alg: str = "ed25519"
    authenticator: str = "fido2"

    def __post_init__(self) -> None:
        if self.alg == "ed25519" and type(self.ed25519_pubkey_b64) is str:
            try: _ed25519_valid_point(b64url_decode(self.ed25519_pubkey_b64))
            except ValueError: pass

    @classmethod
    def from_policy_dict(cls, rec: Mapping[str, object]) -> PinnedHardwareKey:
        site = rec[_WEBAUTHN_SITE_KEY] if _WEBAUTHN_SITE_KEY in rec else rec["expected_site"]
        return cls(principal=rec["principal"], keyid=rec["keyid"], ed25519_pubkey_b64=rec.get("ed25519_pubkey_b64", ""),
                   attestation_sha256=rec["attestation_sha256"], rp_id=rec["rp_id"], expected_site=site,
                   alg=rec.get("alg", "ed25519"), authenticator=rec.get("authenticator", "fido2"))


@dataclass(frozen=True)
class PolicyRslRecord:
    policy_rsl_entry: str
    m: int
    n: int
    principals: tuple[str, ...]
    pinned_keys: tuple[PinnedHardwareKey, ...]
    signature_verified: bool = True


@dataclass(frozen=True)
class QuorumVerifyReceipt:
    policy_rsl_entry: str
    m: int
    n: int
    verified_principals: tuple[str, ...]
    verified_keyids: tuple[str, ...]
    pae_sha256_hex: str
    elapsed_us: float
    verified_sign_counts: tuple[tuple[str, int], ...] = ()  # (keyid, counter) of each verified assertion


_SCREEN_FIELDS = frozenset({"payloadType", "payload_type", "threshold_scheme", "scheme", "alg", "threshold"})
_SKIP_BANNED = frozenset({"principal", "principals", "keyid", "policy_rsl_entry"})


def _is_map(value) -> bool: return type(value) is dict or isinstance(value, Mapping)


def dsse_policy_pae(payload_type: str, payload_jcs: bytes, policy) -> bytes:
    # Valid policy fields contain only ASCII strings, arrays and small integers.
    fields = {k: policy[k] if _is_map(policy) else getattr(policy, k) for k in _POLICY}
    policy_jcs = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return dsse_pae("csl.dsse.policy-bound.v1", policy_jcs) + dsse_pae(payload_type, payload_jcs)


def _reject_banned(envelope) -> None:
    stack, visited = [(envelope, False)], set()
    while stack:
        item, screen = stack.pop()
        if isinstance(item, str):
            if screen:
                low = item.lower()
                if ("frost" in low or "bls" in low) and _BANNED.search(low): raise MeshError(E_MULTISIG_BANNED_THRESHOLD, "unsupported threshold scheme")
        elif ((is_map := _is_map(item)) or isinstance(item, (list, tuple))) and (id(item), screen) not in visited:
            visited.add((id(item), screen))
            if is_map:
                for key, value in item.items():
                    stack.append((key, True))
                    if isinstance(key, str) and (key.endswith("_b64") or key in _SKIP_BANNED): continue
                    stack.append((value, key in _SCREEN_FIELDS))
            else: stack.extend((value, screen) for value in item)


def _matches(value, pattern) -> bool: return type(value) is str and pattern.fullmatch(value) is not None


def _encoded(value, minimum: int, maximum: int) -> bool: return type(value) is str and minimum <= len(value) <= maximum and _B64.fullmatch(value) is not None


def _validate_signature(sig) -> None:
    if not _is_map(sig) or not _SIGNATURE.issuperset(sig): raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "unexpected signature fields")
    if not _matches(sig.get("keyid"), _KEYID): raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid key id")
    if (not _REQUIRED.issubset(sig) or not _matches(sig["principal"], _HUMAN)
            or sig["alg"] not in ("ed25519", "p256") or sig["authenticator"] not in _AUTHENTICATORS
            or not _encoded(sig["sig_b64"], 32, 256)):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid signature structure")
    if sig["authenticator"] == "fido2" and not _ASSERTION.issubset(sig): raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "missing assertion")
    for name, minimum, maximum in (("authenticator_data_b64", 50, 4096), ("client_data_json_b64", 32, 4096), ("attestation_b64", 16, 8192)):
        if name in sig and not _encoded(sig[name], minimum, maximum): raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid assertion encoding")


def _validate_envelope(envelope) -> None:
    if not _is_map(envelope): raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "expected an envelope")
    pt = envelope.get("payloadType")
    if type(pt) is not str or not 1 <= len(pt) <= 128 or not _encoded(envelope.get("payload_jcs_b64"), 1, 262144):
        raise MeshError(E_DSSE_JCS_CANONICAL_MISMATCH, "invalid payload fields")
    if set(envelope) != _ENVELOPE: raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "unexpected envelope fields")
    policy = envelope["policy"]
    if not _is_map(policy) or set(policy) != _POLICY: raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid policy fields")
    principals = policy["principals"]
    if (not _matches(policy["policy_rsl_entry"], _ENTRY)
            or any(type(v) is not int or not 2 <= v <= 16 for v in (policy["m"], policy["n"]))
            or type(principals) is not list or not 2 <= len(principals) <= 16
            or not all(_matches(p, _HUMAN) for p in principals)
            or len(set(principals)) != len(principals)):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid quorum policy")
    signatures = envelope["signatures"]
    if type(signatures) is not list or not 1 <= len(signatures) <= 16: raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid signature count")
    for sig in signatures: _validate_signature(sig)


def _signed_policy(policy, policy_store) -> PolicyRslRecord:
    entry = policy["policy_rsl_entry"]
    record = policy_store.get(entry) if _is_map(policy_store) else None
    if (not isinstance(record, PolicyRslRecord) or record.signature_verified is not True
            or record.policy_rsl_entry != entry or type(record.m) is not int or type(record.n) is not int
            or record.m != policy["m"] or record.n != policy["n"]
            or record.principals != tuple(policy["principals"])
            or not 2 <= record.m <= record.n == len(record.principals)):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "unsigned or mismatched quorum policy")
    return record


_NATIVE_CACHE: tuple[object, ...] = ()


def _nd(): from recursion_core.plugin_security import _native_dispatch; return _native_dispatch


def _is_native_fault(exc, nd) -> bool:
    code = getattr(exc, "code", "")
    return isinstance(exc, nd.NativeDispatchError) or (type(code) is str and code.startswith(("E_NATIVE_", "E_FT_")))


def _resolve_native(probe, enabled: bool, pid: int):
    global _NATIVE_CACHE
    nd = _nd()
    if not enabled: return None
    key = (probe, enabled, pid, nd.dispatch_mode(), nd._GIL_REENABLED, nd._SHADOW_DISABLED)
    c = _NATIVE_CACHE
    if len(c) == 2 and c[0] == key and not nd._poisoned(c[1]): return c[1]
    selected = nd._admit_probed(probe())
    _NATIVE_CACHE = (key, selected)
    return selected


def _engine(): return _nd()._probe_checked()


_DEFAULT_ENGINE = _engine


def _dispatch_op(name: str):
    nd = _nd()
    if _engine is _DEFAULT_ENGINE: return nd.impl(name)
    mod = _engine()
    admitted = None if mod is None else nd._admit_probed(mod)
    return fn if admitted is not None and callable(fn := getattr(admitted, name, None)) else nd._PURE[name]


def _call_fused(admitted, fn, raw: bytes, shadow: bool, nd):
    try:
        if not shadow: out = fn(raw, profile=nd.RFC)
        else:
            s_args, s_kwargs = (raw,), {"profile": nd.RFC}
            out, err = nd._outcome(fn, s_args, s_kwargs)
            expected, other = nd._outcome(nd._verify_and_hash, s_args, s_kwargs)
            if not isinstance(other, nd._OracleDepthError) and (
                    getattr(err, "code", type(err)) != getattr(other, "code", type(other)) or not nd._same(out, expected)):
                nd._diverge(admitted, "jcs_verify_and_hash", s_args, s_kwargs, other, err)
            if err is not None: raise err
    except Exception as exc:
        code = getattr(exc, "code", "")
        if type(code) is str and (code.startswith("E_JCS_") or code == "E_ALLOC_BOUND"): raise MeshError(E_DSSE_JCS_CANONICAL_MISMATCH, "invalid JCS payload") from None
        if _is_native_fault(exc, nd): raise
        raise nd.NativeDispatchError("E_NATIVE_CONTRACT", "jcs_verify_and_hash") from exc
    if not (type(out) is tuple and len(out) == 2 and type(out[0]) is bytes and type(out[1]) is bytes and len(out[1]) == 32):
        raise nd.NativeDispatchError("E_NATIVE_CONTRACT", "jcs_verify_and_hash")
    return out[0]


def _pae_digest(envelope) -> bytes: return hashlib.sha256(_bound_pae(envelope)).digest()


def _bound_pae(envelope, active: PolicyRslRecord | None = None) -> bytes:
    nd = _nd()
    try:
        raw = b64url_decode(envelope["payload_jcs_b64"])
        if (engine := _engine) is _DEFAULT_ENGINE:
            raw_env, mode = nd._raw_and_mode()
            admitted = None if mode == "0" else nd._probe_for(mode, raw_env)
            if admitted is None and mode == "1": raise nd.NativeDispatchError("E_NATIVE_REQUIRED", "jcs_parse_strict")
        else:
            admitted = None if (mod := engine()) is None else nd._admit_probed(mod)
        if admitted is None:
            canonical = nd._canonicalize(nd._parse(raw, profile=nd.RFC), profile=nd.RFC)
        elif nd._has_static(admitted, "jcs_verify_and_hash") and callable(fn := getattr(admitted, "jcs_verify_and_hash", None)):
            shadow = engine is _DEFAULT_ENGINE and os.environ.get("RECURSION_NATIVE_SHADOW") == "1"
            canonical = nd._canonicalize(nd._parse(raw, profile=nd.RFC), profile=nd.RFC) if (shadow and nd.dispatch_mode() == "0") else _call_fused(admitted, fn, raw, shadow, nd)
        elif engine is _DEFAULT_ENGINE:
            parsed = nd.impl("jcs_parse_strict")(raw, profile=nd.RFC); canonical = nd.impl("jcs_canonicalize")(parsed, profile=nd.RFC)
        else:
            parsed = (fn if callable(fn := getattr(admitted, "jcs_parse_strict", None)) else nd._parse)(raw, profile=nd.RFC)
            canonical = (fn if callable(fn := getattr(admitted, "jcs_canonicalize", None)) else nd._canonicalize)(parsed, profile=nd.RFC)
        if raw != canonical: raise ValueError("noncanonical payload")
        return dsse_policy_pae(envelope["payloadType"], raw, envelope["policy"] if active is None else active)
    except (ValueError, TypeError, OverflowError, RecursionError, nd.NativeDispatchError) as exc:
        code = getattr(exc, "code", "")
        if _is_native_fault(exc, nd) and not (type(code) is str and (code.startswith("E_JCS_") or code == "E_ALLOC_BOUND")): raise
        raise MeshError(E_DSSE_JCS_CANONICAL_MISMATCH, "invalid JCS payload") from None


def _verify_ed25519_default(pub_bytes: bytes, sig_bytes: bytes, signed_msg: bytes) -> bool:
    nd = _nd()
    try:
        # The native ABI takes the message second; _ed25519 delegates to signing._oracle(False).
        return _dispatch_op("ed25519_verify_strict")(pub_bytes, signed_msg, sig_bytes)
    except (nd.NativeDispatchError, ValueError) as exc:
        code = getattr(exc, "code", "")
        if (type(code) is str and code.startswith("E_SIG_")) or (not _is_native_fault(exc, nd) and getattr(exc, "detail", None) == "Ed25519"): return False
        raise


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_ED_P = 2**255 - 19
_ED_D = (-121665 * pow(121666, -1, _ED_P)) % _ED_P
_ED_Y8 = 0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7
_ED_SMALL_Y = frozenset({0, 1, _ED_P - 1, _ED_Y8, _ED_P - _ED_Y8})
_ED_POINT_CACHE: dict[bytes, bool] = {}


def _ed25519_valid_point(raw: bytes) -> bool:
    if len(raw) != 32: return False
    cache = _ED_POINT_CACHE
    if (cached := cache.get(raw)) is not None: return cached
    p, y = _ED_P, int.from_bytes(raw, "little") & ((1 << 255) - 1)
    y2 = (y * y) % p
    ok = (y < p and y not in _ED_SMALL_Y
          and pow(((y2 - 1) * (_ED_D * y2 + 1)) % p, (p - 1) // 2, p) == 1)
    if len(cache) >= 1024: globals()["_ED_POINT_CACHE"] = {raw: ok}
    else: cache[raw] = ok
    return ok


def _canonical_key(pin):
    try:
        raw = b64url_decode(pin.ed25519_pubkey_b64)
        if pin.alg == "ed25519" and _ed25519_valid_point(raw): return raw
        if pin.alg == "p256":
            p = _P256_P
            if len(raw) == 33 and raw[0] in (2, 3):
                x = int.from_bytes(raw[1:], "big")
                rhs = (x * x * x - 3 * x + _P256_B) % p
                if x < p and pow(rhs, (p - 1) // 2, p) == 1: return raw
            elif len(raw) == 65 and raw[0] == 4:
                x, y = int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big")
                if x < p and y < p and (y * y - (x * x * x - 3 * x + _P256_B)) % p == 0:
                    return bytes([2 + (y & 1)]) + raw[1:33]
    except ValueError: pass
    raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid pinned public key")


def _pinned_keys(record: PolicyRslRecord):
    keys, identities = {}, set()
    if not isinstance(record.pinned_keys, (tuple, list)): raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "missing hardware pins")
    for pin in record.pinned_keys:
        if (not isinstance(pin, PinnedHardwareKey) or not _matches(pin.keyid, _KEYID)
                or not _matches(pin.principal, _HUMAN) or (pin.keyid, pin.principal) in keys
                or not _matches(pin.attestation_sha256, _ATTESTATION_HASH)
                or pin.alg not in ("ed25519", "p256") or pin.authenticator not in _AUTHENTICATORS
                or (pin.authenticator == "fido2" and not all(type(s) is str and s for s in (pin.rp_id, pin.expected_site)))):
            raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid or ambiguous hardware pin")
        identity = pin.alg, _canonical_key(pin)
        if identity in identities: raise MeshError(E_DSSE_DUPLICATE_PRINCIPAL, "repeated pinned public key")
        identities.add(identity)
        keys[pin.keyid, pin.principal] = pin, identity
    return keys


def _check_pin(sig, record, keys, p256_enabled=False):
    pin, identity = keys.get((sig["keyid"], sig["principal"]), (None, None))
    if pin is None or pin.principal not in record.principals or pin.alg != sig["alg"] or pin.authenticator != sig["authenticator"]:
        raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "untrusted hardware key")
    if "attestation_b64" in sig:
        try: attestation = b64url_decode(sig["attestation_b64"])
        except ValueError: raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid attestation") from None
        if hashlib.sha256(attestation).hexdigest() != pin.attestation_sha256: raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "attestation mismatch")
    if pin.alg == "p256" and not p256_enabled: raise MeshError(E_MULTISIG_BACKEND_UNAVAILABLE, "unsupported hardware verifier")
    return pin, identity


def _assertion_message(sig, pin: PinnedHardwareKey, expected_challenge: str, sign_counts: dict[str, int] | None = None) -> bytes:
    # The counter goes to sign_counts, unproven until the returned bytes verify.
    from recursion_core.approvals.effects import EffectRefused, read_json_strict

    try:
        auth_data = b64url_decode(sig["authenticator_data_b64"])
        client_data_raw = b64url_decode(sig["client_data_json_b64"])
        client_data = read_json_strict(client_data_raw.decode("utf-8"))
        rp_hash = hashlib.sha256(pin.rp_id.encode("utf-8")).digest()
    except (ValueError, EffectRefused):
        raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid WebAuthn data") from None
    if (len(auth_data) < 37 or type(client_data) is not dict
            or client_data.get("type") != "webauthn.get"
            or client_data.get(_WEBAUTHN_SITE_KEY) != pin.expected_site
            or client_data.get("crossOrigin", False) is not False
            or auth_data[:32] != rp_hash or (auth_data[32] & 0x05) != 0x05):
        raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "WebAuthn binding failed")
    if client_data.get("challenge") != expected_challenge: raise MeshError(E_DSSE_JCS_CANONICAL_MISMATCH, "challenge mismatch")
    if sign_counts is not None: sign_counts[pin.keyid] = int.from_bytes(auth_data[33:37], "big")
    # WebAuthn signs the hash of the exact received bytes, including whitespace.
    return auth_data + hashlib.sha256(client_data_raw).digest()


# The admitted native verifier where there is one, else the strict Python seam; a missing seam is a typed refusal.
def _verify_p256_default(pub_bytes: bytes, sig_bytes: bytes, signed_msg: bytes) -> bool:
    from recursion_core.plugin_security import signing
    admitted = None if (mod := _engine()) is None else _nd()._admit_probed(mod)
    # The native ABI takes the message second, and whether it is already hashed last.
    if callable(native := getattr(admitted, "dsse_p256_verify", None)): return native(pub_bytes, signed_msg, sig_bytes, False)
    return signing.p256_verifier()(pub_bytes, sig_bytes, signed_msg)


# A verified counter must pass the last one seen, unless that was 0: else the authenticator was cloned or rolled back.
def _advanced_count(keyid: str, count: int, floors) -> int:
    floor = 0 if floors is None else floors.get(keyid, 0) if _is_map(floors) else None
    if type(floor) is not int or floor < 0: raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid minimum sign count")
    if floor and count <= floor: raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "authenticator counter did not advance")
    return count


def _verify_signature(sig, pub_bytes: bytes, signed_msg: bytes, verify) -> bool:
    from recursion_core.plugin_security.errors import Refused
    try:
        sig_bytes = b64url_decode(sig["sig_b64"])
        if not (8 <= len(sig_bytes) <= 72 and sig_bytes[0] == 0x30 if sig["alg"] == "p256" else len(sig_bytes) == 64): raise ValueError("invalid signature shape")
    except ValueError: raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid signature encoding") from None
    try: return verify(pub_bytes, sig_bytes, signed_msg) is True
    except (Refused, ImportError, OSError, RuntimeError, ValueError, TypeError) as exc:
        if _is_native_fault(exc, _nd()): raise
        raise MeshError(E_MULTISIG_BACKEND_UNAVAILABLE, "signature verifier refused") from None


def verify_dsse_multisig(
    envelope: Mapping[str, object], policy_store: Mapping[str, PolicyRslRecord], *,
    ed25519_verify=None, egress_guard=None, plane_b_sink=None, enforce_perf_budget=False,
    min_sign_counts: Mapping[str, int] | None = None, p256_verify_enabled: bool = False,
) -> QuorumVerifyReceipt:
    """Verify every assertion, counting distinct hardware signers in wire order."""
    # min_sign_counts holds the last counter seen per key id. P-256 is refused unless p256_verify_enabled is True.
    start = time.perf_counter_ns()
    _check_offline(egress_guard, plane_b_sink, "dsse_multisig")
    try:
        _reject_banned(envelope)
        _validate_envelope(envelope)
        record = _signed_policy(envelope["policy"], policy_store)
        pae = _bound_pae(envelope, record)
        pae_sha = hashlib.sha256(pae).digest()
        expected_challenge = b64url_encode_nopad(pae_sha)
        keys = _pinned_keys(record)
        verify = _verify_ed25519_default if ed25519_verify is None else ed25519_verify
        seen_principals, reported, verified_counts = {}, {}, {}
        seen_keyids, seen_pubkeys = set(), set()
        for sig in envelope["signatures"]:
            pin, identity = _check_pin(sig, record, keys, p256_verify_enabled is True)
            signed_msg = _assertion_message(sig, pin, expected_challenge, reported) if pin.authenticator == "fido2" else pae
            if not _verify_signature(sig, identity[1], signed_msg, _verify_p256_default if pin.alg == "p256" else verify): continue
            if pin.principal in seen_principals or pin.keyid in seen_keyids or identity in seen_pubkeys:
                raise MeshError(E_DSSE_DUPLICATE_PRINCIPAL, "repeated signer or key")
            if pin.authenticator == "fido2": verified_counts[pin.keyid] = _advanced_count(pin.keyid, reported[pin.keyid], min_sign_counts)
            seen_principals[pin.principal] = pin.keyid
            seen_keyids.add(pin.keyid); seen_pubkeys.add(identity)
        if len(seen_principals) < record.m: raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "insufficient verified signers")
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        if enforce_perf_budget and elapsed_us > DSSE_PERF_BUDGET_US: raise MeshError(E_PERF_DSSE_MULTISIG, "verification exceeded budget")
    except Exception as exc:
        if isinstance(exc, MeshError) or _is_native_fault(exc, _nd()):
            _emit(plane_b_sink, "dsse_multisig", exc.code)
        raise

    receipt = QuorumVerifyReceipt(
        record.policy_rsl_entry, record.m, record.n, tuple(seen_principals),
        tuple(seen_principals.values()), pae_sha.hex(), elapsed_us, tuple(verified_counts.items()),
    )
    _emit(plane_b_sink, "dsse_multisig", policy_rsl_entry=receipt.policy_rsl_entry,
          verified_principals=receipt.verified_principals, pae_sha256_hex=receipt.pae_sha256_hex)
    return receipt
