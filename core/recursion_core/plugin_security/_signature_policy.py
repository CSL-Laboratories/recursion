"""Signature execution policy shared by the plugin loader and the daemon hosts (GV-22).

``TrustStore.classify()`` only classifies: a missing, failed, untrusted or revoked signature
comes back ``unsigned`` with a specific reason. Whether such a plugin may *run* is an
execution decision, made here, from the classification the verifier already produced:

* ``CLASSIFY_ONLY``: no decision; the loader's standalone default (classification only).
* ``ALLOW_MISSING`` is the standalone ``PluginHost()`` default. An absent ``manifest.sig``
  permits unsigned loading. A failing signature or a revoked or colliding key is refused.
* ``REQUIRE_SIGNED`` requires a valid signature under a trusted, non-revoked key.
  Both ``compose_control()`` (the installed Linux daemon) and ``compose_local_runtime()``
  enforce it unconditionally.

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
MAX_SIGNATURE_BYTES = 4096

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
    # Pin the buffer length until the bounded copy, even for a mutable bytearray.
    with memoryview(raw) as view:
        if view.nbytes > MAX_SIGNATURE_BYTES:
            raise Refused("signature_invalid", prefix + "signature is too large")
        data = view.tobytes()
    if b"\x00" in data:
        raise Refused("signature_invalid", prefix + "signature contains NUL")
    try:
        text = data.decode("ascii")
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
    if type(signature_present) is not bool:
        raise ValueError("signature_present must be a boolean")
    if type(trust_state) is not str or type(reason) is not str:
        raise ValueError("trust_state and reason must be strings")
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
