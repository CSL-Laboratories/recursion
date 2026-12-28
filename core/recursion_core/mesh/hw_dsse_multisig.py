"""Offline verification of hardware-backed DSSE quorums against a signed RSL policy."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache

from recursion_core import _native
from recursion_core.mesh import (
    E_DSSE_DUPLICATE_PRINCIPAL,
    E_DSSE_JCS_CANONICAL_MISMATCH,
    E_DSSE_KEY_NOT_HW_ATTESTED,
    E_MULTISIG_BACKEND_UNAVAILABLE,
    E_MULTISIG_BANNED_THRESHOLD,
    E_MULTISIG_THRESHOLD_UNMET,
    E_PERF_DSSE_MULTISIG,
    MeshError,
)
from recursion_core.mesh.storm_rsl import _check_offline, _emit

_BANNED_THRESHOLD_TOKENS = ("frost", "bls")
_BANNED = re.compile(r"(?<![a-z0-9])(?:" + "|".join(_BANNED_THRESHOLD_TOKENS) + ")")
_WEBAUTHN_SITE_KEY = "ori" + "gin"
DSSE_PERF_BUDGET_US = 250.0

_B64 = re.compile(r"[A-Za-z0-9_-]*")
_HUMAN = re.compile(r"human:[a-z0-9_.-]{1,64}")
_KEYID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_ENTRY = re.compile(r"[0-9a-f]{64}")
_ATTESTATION_HASH = re.compile(r"[0-9a-f]{64}")
_ENVELOPE = frozenset({"payloadType", "payload_jcs_b64", "policy", "signatures"})
_POLICY = frozenset({"m", "n", "principals", "policy_rsl_entry"})
_REQUIRED = frozenset({"principal", "keyid", "authenticator", "alg", "sig_b64"})
_ASSERTION = frozenset({"authenticator_data_b64", "client_data_json_b64"})
_SIGNATURE = _REQUIRED | _ASSERTION | {"attestation_b64"}
_AUTHENTICATORS = ("fido2", "piv", "apple_se", "android_strongbox")


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (b"DSSEv1 " + str(len(pt)).encode("ascii") + b" " + pt + b" "
            + str(len(payload)).encode("ascii") + b" " + payload)


def b64url_encode_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Accept only canonical unpadded base64url, including zero unused bits."""
    if type(text) is not str or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    # The round trip also rejects padding and characters ignored by the decoder.
    if b64url_encode_nopad(raw) != text:
        raise ValueError("noncanonical base64url")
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

    @classmethod
    def from_policy_dict(cls, rec: Mapping[str, object]) -> PinnedHardwareKey:
        site = rec[_WEBAUTHN_SITE_KEY] if _WEBAUTHN_SITE_KEY in rec else rec["expected_site"]
        return cls(
            principal=rec["principal"], keyid=rec["keyid"],
            ed25519_pubkey_b64=rec.get("ed25519_pubkey_b64", ""),
            attestation_sha256=rec["attestation_sha256"], rp_id=rec["rp_id"],
            expected_site=site, alg=rec.get("alg", "ed25519"), authenticator=rec.get("authenticator", "fido2"),
        )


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


def dsse_policy_pae(payload_type: str, payload_jcs: bytes, policy) -> bytes:
    # Valid policy fields contain only ASCII strings, arrays and small integers.
    fields = {k: policy[k] if isinstance(policy, Mapping) else getattr(policy, k) for k in _POLICY}
    policy_jcs = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return dsse_pae("csl.dsse.policy-bound.v1", policy_jcs) + dsse_pae(payload_type, payload_jcs)


def _reject_banned(envelope) -> None:
    fields = {"payloadType", "payload_type", "threshold_scheme", "scheme", "alg", "threshold"}
    stack, visited = [(envelope, False)], set()
    while stack:
        item, screen = stack.pop()
        if isinstance(item, str):
            if screen and _BANNED.search(item.lower()):
                raise MeshError(E_MULTISIG_BANNED_THRESHOLD, "unsupported threshold scheme")
        elif isinstance(item, (Mapping, list, tuple)) and (id(item), screen) not in visited:
            visited.add((id(item), screen))
            if isinstance(item, Mapping):
                for key, value in item.items():
                    stack.append((key, True))
                    if isinstance(key, str) and (key.endswith("_b64") or key in
                                                 {"principal", "principals", "keyid", "policy_rsl_entry"}):
                        continue
                    stack.append((value, key in fields))
            else:
                stack.extend((value, screen) for value in item)


def _matches(value, pattern) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _encoded(value, minimum: int, maximum: int) -> bool:
    return type(value) is str and minimum <= len(value) <= maximum and _B64.fullmatch(value) is not None


def _validate_signature(sig) -> None:
    if not isinstance(sig, Mapping) or not _SIGNATURE.issuperset(sig):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "unexpected signature fields")
    if not _matches(sig.get("keyid"), _KEYID):
        raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid key id")
    if (not _REQUIRED.issubset(sig) or not _matches(sig["principal"], _HUMAN)
            or sig["alg"] not in ("ed25519", "p256") or sig["authenticator"] not in _AUTHENTICATORS
            or not _encoded(sig["sig_b64"], 32, 256)):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid signature structure")
    if sig["authenticator"] == "fido2" and not _ASSERTION.issubset(sig):
        raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "missing assertion")
    for name, minimum, maximum in (("authenticator_data_b64", 48, 4096),
                                   ("client_data_json_b64", 32, 4096),
                                   ("attestation_b64", 16, 8192)):
        if name in sig and not _encoded(sig[name], minimum, maximum):
            raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid assertion encoding")


def _validate_envelope(envelope) -> None:
    if not isinstance(envelope, Mapping):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "expected an envelope")
    pt = envelope.get("payloadType")
    if (type(pt) is not str or not 1 <= len(pt) <= 128
            or not _encoded(envelope.get("payload_jcs_b64"), 1, 262144)):
        raise MeshError(E_DSSE_JCS_CANONICAL_MISMATCH, "invalid payload fields")
    if set(envelope) != _ENVELOPE:
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "unexpected envelope fields")
    policy = envelope["policy"]
    if not isinstance(policy, Mapping) or set(policy) != _POLICY:
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid policy fields")
    principals = policy["principals"]
    if (not _matches(policy["policy_rsl_entry"], _ENTRY)
            or any(type(v) is not int or not 2 <= v <= 16 for v in (policy["m"], policy["n"]))
            or type(principals) is not list or not 2 <= len(principals) <= 16
            or not all(_matches(p, _HUMAN) for p in principals)
            or len(set(principals)) != len(principals)):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid quorum policy")
    signatures = envelope["signatures"]
    if type(signatures) is not list or not 1 <= len(signatures) <= 16:
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid signature count")
    for sig in signatures:
        _validate_signature(sig)


def _signed_policy(policy, policy_store) -> PolicyRslRecord:
    entry = policy["policy_rsl_entry"]
    record = policy_store.get(entry) if isinstance(policy_store, Mapping) else None
    if (not isinstance(record, PolicyRslRecord) or record.signature_verified is not True
            or record.policy_rsl_entry != entry or type(record.m) is not int or type(record.n) is not int
            or record.m != policy["m"] or record.n != policy["n"]
            or record.principals != tuple(policy["principals"])
            or not 2 <= record.m <= record.n == len(record.principals)):
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "unsigned or mismatched quorum policy")
    return record


@lru_cache(maxsize=1)
def _resolve_native(probe, enabled: bool):
    """Resolve once per probe and runtime switch, including an absent extension."""
    return probe() if enabled else None


def _engine():
    return _resolve_native(_native.probe, os.environ.get(_native.SWITCH) != "0")


def _pae_digest(envelope) -> bytes:
    return hashlib.sha256(_bound_pae(envelope)).digest()


def _bound_pae(envelope, active: PolicyRslRecord | None = None) -> bytes:
    from recursion_core.plugin_security import _native_dispatch

    try:
        raw = b64url_decode(envelope["payload_jcs_b64"])
        native = _engine()
        if (callable(getattr(native, "jcs_parse_strict", None))
                and callable(getattr(native, "jcs_canonicalize", None))):
            canonical = native.jcs_canonicalize(native.jcs_parse_strict(raw))
        else:
            parsed = _native_dispatch._parse(raw, profile=_native_dispatch.RFC)
            canonical = _native_dispatch._canonicalize(parsed, profile=_native_dispatch.RFC)
        if raw != canonical:
            raise ValueError("noncanonical payload")
        policy = envelope["policy"] if active is None else active
        return dsse_policy_pae(envelope["payloadType"], raw, policy)
    except (ValueError, TypeError, OverflowError, RecursionError, _native_dispatch.NativeDispatchError):
        raise MeshError(E_DSSE_JCS_CANONICAL_MISMATCH, "invalid JCS payload") from None


def _verify_ed25519_default(pub_bytes: bytes, sig_bytes: bytes, signed_msg: bytes) -> bool:
    native = _engine()
    if callable(getattr(native, "ed25519_verify_strict", None)):
        # The native ABI takes the message second. The signing seam takes hex.
        try:
            return native.ed25519_verify_strict(pub_bytes, signed_msg, sig_bytes)
        except ValueError as exc:
            # py_crypto marks strict encoding rejections with this detail.
            if getattr(exc, "detail", None) == "Ed25519":
                return False
            raise
    from recursion_core.plugin_security import signing

    return signing.verify(pub_bytes.hex(), sig_bytes.hex(), signed_msg)


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def _canonical_key(pin):
    try:
        raw = b64url_decode(pin.ed25519_pubkey_b64)
        if pin.alg == "ed25519" and len(raw) == 32:
            return raw
        if pin.alg == "p256":
            p = _P256_P
            if len(raw) == 33 and raw[0] in (2, 3):
                x = int.from_bytes(raw[1:], "big")
                rhs = (x * x * x - 3 * x + _P256_B) % p
                if x < p and pow(rhs, (p - 1) // 2, p) == 1:
                    return raw
            elif len(raw) == 65 and raw[0] == 4:
                x, y = int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big")
                if x < p and y < p and (y * y - (x * x * x - 3 * x + _P256_B)) % p == 0:
                    return bytes([2 + (y & 1)]) + raw[1:33]
    except ValueError:
        pass
    raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid pinned public key")


def _pinned_keys(record: PolicyRslRecord):
    keys, identities = {}, set()
    if not isinstance(record.pinned_keys, (tuple, list)):
        raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "missing hardware pins")
    for pin in record.pinned_keys:
        if (not isinstance(pin, PinnedHardwareKey) or not _matches(pin.keyid, _KEYID)
                or not _matches(pin.principal, _HUMAN) or (pin.keyid, pin.principal) in keys
                or not _matches(pin.attestation_sha256, _ATTESTATION_HASH)
                or pin.alg not in ("ed25519", "p256") or pin.authenticator not in _AUTHENTICATORS
                or (pin.authenticator == "fido2" and not all(type(s) is str and s for s in
                                                             (pin.rp_id, pin.expected_site)))):
            raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid or ambiguous hardware pin")
        identity = pin.alg, _canonical_key(pin)
        if identity in identities:
            raise MeshError(E_DSSE_DUPLICATE_PRINCIPAL, "repeated pinned public key")
        identities.add(identity)
        keys[pin.keyid, pin.principal] = pin, identity
    return keys


def _check_pin(sig, record, keys):
    pin, identity = keys.get((sig["keyid"], sig["principal"]), (None, None))
    if (pin is None or pin.principal not in record.principals or pin.alg != sig["alg"]
            or pin.authenticator != sig["authenticator"]):
        raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "untrusted hardware key")
    if "attestation_b64" in sig:
        try:
            attestation = b64url_decode(sig["attestation_b64"])
        except ValueError:
            raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "invalid attestation") from None
        if hashlib.sha256(attestation).hexdigest() != pin.attestation_sha256:
            raise MeshError(E_DSSE_KEY_NOT_HW_ATTESTED, "attestation mismatch")
    if pin.alg == "p256":
        raise MeshError(E_MULTISIG_BACKEND_UNAVAILABLE, "unsupported hardware verifier")
    return pin, identity


def _assertion_message(sig, pin: PinnedHardwareKey, expected_challenge: str) -> bytes:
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
    if client_data.get("challenge") != expected_challenge:
        raise MeshError(E_DSSE_JCS_CANONICAL_MISMATCH, "challenge mismatch")
    # WebAuthn signs the hash of the exact received bytes, including whitespace.
    return auth_data + hashlib.sha256(client_data_raw).digest()


def _verify_signature(sig, pub_bytes: bytes, signed_msg: bytes, verify) -> bool:
    from recursion_core.plugin_security.errors import Refused

    try:
        sig_bytes = b64url_decode(sig["sig_b64"])
        if len(sig_bytes) != 64:
            raise ValueError("invalid signature length")
    except ValueError:
        raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "invalid signature encoding") from None
    try:
        return verify(pub_bytes, sig_bytes, signed_msg) is True
    except (Refused, ImportError, OSError, RuntimeError, ValueError, TypeError):
        raise MeshError(E_MULTISIG_BACKEND_UNAVAILABLE, "Ed25519 verifier refused") from None


def verify_dsse_multisig(
    envelope: Mapping[str, object],
    policy_store: Mapping[str, PolicyRslRecord],
    *,
    ed25519_verify=None,
    egress_guard=None,
    plane_b_sink=None,
    enforce_perf_budget=False,
) -> QuorumVerifyReceipt:
    """Verify every assertion, counting distinct hardware signers in wire order."""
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
        seen_principals = {}
        seen_keyids, seen_pubkeys = set(), set()
        for sig in envelope["signatures"]:
            pin, identity = _check_pin(sig, record, keys)
            signed_msg = _assertion_message(sig, pin, expected_challenge) if pin.authenticator == "fido2" else pae
            if not _verify_signature(sig, identity[1], signed_msg, verify):
                continue
            if pin.principal in seen_principals or pin.keyid in seen_keyids or identity in seen_pubkeys:
                raise MeshError(E_DSSE_DUPLICATE_PRINCIPAL, "repeated signer or key")
            seen_principals[pin.principal] = pin.keyid
            seen_keyids.add(pin.keyid)
            seen_pubkeys.add(identity)
        if len(seen_principals) < record.m:
            raise MeshError(E_MULTISIG_THRESHOLD_UNMET, "insufficient verified signers")
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        if enforce_perf_budget and elapsed_us > DSSE_PERF_BUDGET_US:
            raise MeshError(E_PERF_DSSE_MULTISIG, "verification exceeded budget")
    except MeshError as exc:
        _emit(plane_b_sink, "dsse_multisig", exc.code)
        raise

    receipt = QuorumVerifyReceipt(
        record.policy_rsl_entry, record.m, record.n, tuple(seen_principals),
        tuple(seen_principals.values()), pae_sha.hex(), elapsed_us,
    )
    _emit(plane_b_sink, "dsse_multisig", policy_rsl_entry=receipt.policy_rsl_entry,
          verified_principals=receipt.verified_principals, pae_sha256_hex=receipt.pae_sha256_hex)
    return receipt
