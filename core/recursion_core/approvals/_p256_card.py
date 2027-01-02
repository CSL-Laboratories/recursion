"""P-256 keys, signatures and WebAuthn assertions for effect cards, in the standard library alone.

This module decides what is well formed and never whether a signature is genuine: that verdict comes only
from ``plugin_security.signing.p256_verifier``. Without it every P-256 signature is refused.

On the wire a key is a SEC1 point, compressed (33 bytes) or uncompressed (65 bytes), and a signature is the
64 byte IEEE P1363 form with a low S. Both travel as unpadded base64url.
"""

from __future__ import annotations

import base64
import hashlib

# The card module imports this one too. Each reads the other's names only when called.
from recursion_core.approvals import effect_card as _card
from recursion_core.plugin_security import signing

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
KEY_TEXT = r"[A-Za-z0-9_-]{44}|[A-Za-z0-9_-]{87}"
# Authenticator data flags (WebAuthn section 6.1).
_UP_UV, _BACKUP_ELIGIBLE, _BACKED_UP, _ATTESTED, _EXTENSIONS = 0x05, 0x08, 0x10, 0x40, 0x80
_AUTH_BYTES = 37  # rpIdHash, flags and the signature counter


def compressed_point(raw_key: bytes) -> bytes:
    """The 33 byte identity of a SEC1 point that is on the curve, or a schema refusal.

    Infinity has no 33 or 65 byte encoding, so the length rule already refuses it.
    """
    _card._check(type(raw_key) is bytes and len(raw_key) in (33, 65), detail="P-256 key length")
    x = int.from_bytes(raw_key[1:33], "big")
    rhs = (x * x * x - 3 * x + P256_B) % P256_P
    if len(raw_key) == 33:
        on_curve = raw_key[0] in (2, 3) and pow(rhs, (P256_P - 1) // 2, P256_P) == 1
        identity = raw_key
    else:
        y = int.from_bytes(raw_key[33:], "big")
        on_curve = raw_key[0] == 4 and y < P256_P and y * y % P256_P == rhs
        identity = bytes([2 + (y & 1)]) + raw_key[1:33]
    _card._check(x < P256_P and on_curve, detail="P-256 key is not on the curve")
    return identity


def key_identity(pubkey_b64u: str) -> str:
    """One text per key, so the two encodings of a point never pass for two principals."""
    _card._match(KEY_TEXT, pubkey_b64u)
    raw = base64.urlsafe_b64decode(pubkey_b64u + "=" * (-len(pubkey_b64u) % 4))
    _card._check(_card._encode(raw) == pubkey_b64u, detail="P-256 key text")
    return _card._encode(compressed_point(raw))


def _der_integer(value: int) -> bytes:
    raw = value.to_bytes(value.bit_length() // 8 + 1, "big")  # room for the sign bit, and no more
    return bytes([2, len(raw)]) + raw


def p1363_to_canonical_der(raw_sig: bytes) -> bytes:
    """Minimal DER for a canonical ``r || s``, or a signature refusal. A high S is refused, never folded."""
    _card._check(type(raw_sig) is bytes and len(raw_sig) == 64, _card._BAD_SIG, detail="P-256 signature length")
    r, s = int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big")
    _card._check(1 <= r < P256_N and 1 <= s <= P256_N // 2, _card._BAD_SIG, detail="P-256 signature range")
    body = _der_integer(r) + _der_integer(s)
    return bytes([0x30, len(body)]) + body


def verify_p256(raw_key: bytes, raw_sig: bytes, msg: bytes) -> bool:
    """Whether the signature over SHA-256 of ``msg`` is genuine.

    A malformed input, or a verifier that is missing, refused or faulty, is a signature refusal and never
    falls back to another algorithm.
    """
    try:
        compressed_point(raw_key)
    except _card.EffectCardError as exc:
        raise _card.EffectCardError(_card._BAD_SIG, exc.detail) from exc
    sig_der = p1363_to_canonical_der(raw_sig)
    _card._check(type(msg) is bytes, _card._BAD_SIG, detail="P-256 message")
    provider = getattr(signing, "p256_verifier", None)
    _card._check(provider is not None, _card._BAD_SIG, detail="P-256 verifier unavailable")
    try:
        return provider()(raw_key, sig_der, msg) is True
    except Exception as exc:
        raise _card.EffectCardError(_card._BAD_SIG, "P-256 verifier unavailable") from exc


def _authenticator_ok(data, rp_id) -> bool:
    if type(data) is not bytes or len(data) < _AUTH_BYTES:
        return False
    flags = data[32]
    return (data[:32] == hashlib.sha256(rp_id.encode("ascii")).digest()
            and flags & _UP_UV == _UP_UV
            and not flags & _ATTESTED  # only a registration carries a key
            and not (flags & _BACKED_UP and not flags & _BACKUP_ELIGIBLE)
            and (len(data) > _AUTH_BYTES) == bool(flags & _EXTENSIONS))


def webauthn_approval_message(approval_body_jcs: bytes, authenticator_data: bytes, client_data_json: bytes, *,
                              expected_rp_id: str, expected_origin: str) -> bytes:
    """The bytes an authenticator signed to approve ``approval_body_jcs``, for ``verify_p256``.

    The body is the canonical approval without its signature. Unreadable JSON keeps the strict reader's own
    refusal. Every failed binding is ``E_CARD_BAD_SIGNATURE``. The signature counter is not judged here.
    """
    def require(ok, detail): _card._check(ok, _card._BAD_SIG, detail=detail)

    require(all(type(text) is str and text and text.isascii() for text in (expected_rp_id, expected_origin))
            and expected_origin != "null", "WebAuthn expectations")
    body = _card.parse_strict_jcs(approval_body_jcs)
    _card._check(_card.jcs_bytes(body) == approval_body_jcs, detail="approval body is not canonical")
    require(_authenticator_ok(authenticator_data, expected_rp_id), "WebAuthn authenticator data")
    client = _card.parse_strict_jcs(client_data_json)
    challenge = _card._encode(hashlib.sha256(_card.APPROVAL_SIGN_PREFIX + approval_body_jcs).digest())
    require(client.get("type") == "webauthn.get", "WebAuthn type")
    require(client.get("origin") == expected_origin, "WebAuthn origin")
    # A browser names a top origin only for a cross-origin frame.
    require(client.get("crossOrigin", False) is False and "topOrigin" not in client, "WebAuthn cross-origin")
    require(client.get("challenge") == challenge, "WebAuthn challenge")
    # The authenticator hashed the received bytes, whitespace included.
    return authenticator_data + hashlib.sha256(client_data_json).digest()
