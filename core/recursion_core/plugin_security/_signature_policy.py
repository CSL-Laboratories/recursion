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

# The most bytes a ``manifest.sig`` holds: the figure every reader of the file has (registry.MAX_SIGNATURE_BYTES).
_MAX_SIGNATURE_BYTES = 4096

# The verdicts ``TrustStore.classify()`` gives, closed: one it does not give is malformed, never accepted.
_SIGNED_REASON = "signature_valid_trusted_key"
# What may stand beside an absent signature: the verifier's two answers for one, and the word a host uses for it.
_ABSENT_REASONS = frozenset({"signature_invalid", "signer_not_on_trusted_list", "signature_missing"})

# Reasons no policy that executes code accepts, signature file or not: the developer key
# itself is revoked, or its ID names a different trusted key.
_ALWAYS_REFUSED_REASONS = frozenset({"signer_key_revoked", "signer_key_id_collision"})


def validate_signature_policy(policy: str) -> str:
    """Return ``policy`` when it is one of ``SIGNATURE_POLICIES``; fail closed otherwise."""
    if type(policy) is not str:  # not shown: its own repr would run here
        raise ValueError("unknown signature policy: not a string")
    if policy not in SIGNATURE_POLICIES:
        raise ValueError(f"unknown signature policy: {policy[:64]!r}")
    return policy


def decode_signature_bytes(raw: bytes | None, *, label: str = "") -> str | None:
    """Strictly decode ``manifest.sig`` bytes; ``None`` (no file) stays ``None``.

    The bytes must be ASCII. At most one trailing ``\\r\\n`` or ``\\n`` is removed; nothing
    else is normalised, so stray spaces, extra newlines or uppercase hex reach the verifier
    and are rejected there. A present file that is empty or only whitespace is not absence:
    it is ``signature_invalid``, as is one of more than ``_MAX_SIGNATURE_BYTES``.
    """
    if raw is None:
        return None
    prefix = f"{label}: " if label else ""
    if type(raw) is not bytes and type(raw) is not bytearray:  # a subclass's ``__bytes__`` can give other bytes
        raise Refused("signature_invalid", prefix + "signature is not bytes")
    raw = bytes(raw[:_MAX_SIGNATURE_BYTES + 1])  # one read: another thread can still grow the caller's bytearray
    if len(raw) > _MAX_SIGNATURE_BYTES:
        raise Refused("signature_invalid", prefix + "signature is too long")
    try:
        text = raw.decode("ascii")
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
    (the verifier's reason in the detail) for every other refusal, a verdict that is not an
    exact ``bool`` and two exact ``str`` among them: a ``str`` subclass with its own hash is
    missed by the set of refused reasons. A verdict the verifier never gives is malformed too: a
    trust state other than ``signed`` and ``unsigned``, ``signed`` with no signature or with any
    reason but the valid one, and an absent signature with an unknown reason. ``CLASSIFY_ONLY``
    never refuses.
    """
    validate_signature_policy(policy)
    if policy == CLASSIFY_ONLY:
        return

    def _detail(msg: str) -> str:
        return f"{label}: {msg}" if label else msg

    if type(signature_present) is not bool or type(trust_state) is not str or type(reason) is not str:
        raise Refused("signature_invalid", _detail("the verifier's verdict is malformed"))
    signed = trust_state == "signed"
    if policy == REQUIRE_SIGNED and not signature_present:
        raise Refused("signature_missing", _detail("manifest.sig is required"))
    if reason in _ALWAYS_REFUSED_REASONS:
        raise Refused("signature_invalid", _detail(reason))
    if ((not signed and trust_state != "unsigned") or (signed and (not signature_present or reason != _SIGNED_REASON))
            or (not signature_present and reason not in _ABSENT_REASONS)):
        raise Refused("signature_invalid", _detail("the verifier's verdict is malformed"))
    # Under REQUIRE_SIGNED a signature is present by now; ALLOW_MISSING lets only its absence through.
    if signature_present and not signed:
        raise Refused("signature_invalid", _detail(reason))
