"""Signature execution policy shared by the plugin loader and the daemon hosts (GV-22).

``TrustStore.classify()`` only classifies: a missing, failed, untrusted or revoked signature
comes back ``unsigned`` with a specific reason. Whether such a plugin may *run* is an
execution decision, made here, from the classification the verifier already produced:

* ``CLASSIFY_ONLY``: no decision; the loader's standalone default (classification only).
* ``ALLOW_MISSING``: a genuinely absent ``manifest.sig`` loads as unsigned; a present
  signature that fails verification is refused, and a revoked or colliding developer key
  is refused even with no signature. The direct Linux operator host's default.
* ``REQUIRE_SIGNED``: only a signature that verifies under a trusted, non-revoked key
  runs. The cross-OS local runtime's policy.

This module reads no file, builds no trust store, opens no connection and implements no
cryptography: it consumes the verifier's verdict and raises a typed refusal.
"""

from __future__ import annotations

from .errors import Refused

__all__ = [
    "ALLOW_MISSING",
    "CLASSIFY_ONLY",
    "REQUIRE_SIGNED",
    "SIGNATURE_POLICIES",
    "decode_signature_bytes",
    "enforce_signature_policy",
    "validate_signature_policy",
]

CLASSIFY_ONLY = "classify_only"
ALLOW_MISSING = "allow_missing"
REQUIRE_SIGNED = "require_signed"
SIGNATURE_POLICIES = frozenset({CLASSIFY_ONLY, ALLOW_MISSING, REQUIRE_SIGNED})

# Reasons no policy that executes code accepts, signature file or not: the developer key
# itself is revoked, or its ID names a different trusted key.
_ALWAYS_REFUSED_REASONS = frozenset({"signer_key_revoked", "signer_key_id_collision"})


def validate_signature_policy(policy: str) -> str:
    """Return ``policy`` when it is one of ``SIGNATURE_POLICIES``; fail closed otherwise."""
    if type(policy) is not str or policy not in SIGNATURE_POLICIES:
        raise ValueError(f"unknown signature policy: {policy!r}")
    return policy


def decode_signature_bytes(raw: bytes | None, *, label: str = "") -> str | None:
    """Strictly decode ``manifest.sig`` bytes; ``None`` (no file) stays ``None``.

    The bytes must be ASCII. At most one trailing ``\\r\\n`` or ``\\n`` is removed; nothing
    else is normalised, so stray spaces, extra newlines or uppercase hex reach the verifier
    and are rejected there. A present file that is empty or only whitespace is not absence:
    it is ``signature_invalid``.
    """
    if raw is None:
        return None
    prefix = f"{label}: " if label else ""
    if not isinstance(raw, (bytes, bytearray)):
        raise Refused("signature_invalid", prefix + "signature is not bytes")
    try:
        text = bytes(raw).decode("ascii")
    except UnicodeDecodeError:
        raise Refused("signature_invalid", prefix + "signature is not ASCII") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text or not text.strip():
        raise Refused("signature_invalid", prefix + "signature is empty")
    return text


def enforce_signature_policy(*, policy: str, signature_present: bool, trust_state: str,
                             reason: str, label: str = "") -> None:
    """Refuse execution under ``policy`` given the verifier's ``trust_state`` and ``reason``.

    ``signature_missing`` when ``REQUIRE_SIGNED`` meets no signature; ``signature_invalid``
    (the verifier's reason in the detail) for every other refusal. ``CLASSIFY_ONLY`` never
    refuses.
    """
    validate_signature_policy(policy)
    if policy == CLASSIFY_ONLY:
        return

    def _detail(msg: str) -> str:
        return f"{label}: {msg}" if label else msg

    if policy == REQUIRE_SIGNED:
        if not signature_present:
            raise Refused("signature_missing", _detail("manifest.sig is required"))
        if trust_state != "signed":
            raise Refused("signature_invalid", _detail(reason))
        return
    # ALLOW_MISSING
    if reason in _ALWAYS_REFUSED_REASONS:
        raise Refused("signature_invalid", _detail(reason))
    if signature_present and trust_state != "signed":
        raise Refused("signature_invalid", _detail(reason))
