"""Post-quantum domain registry and length-prefixed preimage builder (D37A PQ-1c, Finding F-2).

Zero crypto imports (D42/D43 lazy-backend compliant). Enforces per-domain allowed algorithm suite sets
so a root-only suite such as ``slh-dsa-root-v1`` can never satisfy a plugin manifest domain check.
"""

from __future__ import annotations

import re
import struct
from types import MappingProxyType

from .errors import Refused

__all__ = [
    "ALLOWED_SUITES_BY_DOMAIN",
    "DOMAIN_KEY_BINDING",
    "DOMAIN_NODE_RECEIPT",
    "DOMAIN_PLUGIN_MANIFEST",
    "DOMAIN_REMOTE_HELLO",
    "DOMAIN_REVOKED_KEYS_V2",
    "DOMAIN_STOP_RECEIPT",
    "SUITE_ED25519",
    "SUITE_HYBRID_MLDSA65",
    "SUITE_SLH_DSA_ROOT",
    "build_preimage",
    "check_domain_suite",
    "lp",
]

SUITE_ED25519 = "ed25519-v1"
SUITE_HYBRID_MLDSA65 = "hybrid-ed25519-mldsa65-v1"
SUITE_SLH_DSA_ROOT = "slh-dsa-root-v1"

DOMAIN_PLUGIN_MANIFEST = "recursion/plugin-manifest/v1"
DOMAIN_KEY_BINDING = "recursion/key-binding/v1"
DOMAIN_REVOKED_KEYS_V2 = "recursion/revoked-keys/v2"
DOMAIN_STOP_RECEIPT = "recursion/stop_receipt.v1"
DOMAIN_REMOTE_HELLO = "recursion/remote-hello/v1"
DOMAIN_NODE_RECEIPT = "recursion/node-receipt/v1"

ALLOWED_SUITES_BY_DOMAIN = MappingProxyType({
    DOMAIN_PLUGIN_MANIFEST: frozenset({SUITE_HYBRID_MLDSA65}),
    DOMAIN_KEY_BINDING: frozenset({SUITE_HYBRID_MLDSA65, SUITE_SLH_DSA_ROOT}),
    DOMAIN_REVOKED_KEYS_V2: frozenset({SUITE_HYBRID_MLDSA65, SUITE_SLH_DSA_ROOT}),
    DOMAIN_STOP_RECEIPT: frozenset({SUITE_ED25519, SUITE_HYBRID_MLDSA65}),
    DOMAIN_REMOTE_HELLO: frozenset({SUITE_ED25519, SUITE_HYBRID_MLDSA65}),
    DOMAIN_NODE_RECEIPT: frozenset({SUITE_ED25519, SUITE_HYBRID_MLDSA65}),
})

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MAX_DOMAIN_BYTES = 256


def check_domain_suite(domain: str, suite: str) -> None:
    """Refuse any unknown domain or suite disallowed for ``domain`` (D37A Finding F-2)."""
    if type(domain) is not str or domain not in ALLOWED_SUITES_BY_DOMAIN:
        raise Refused("unknown_pq_domain", f"unknown PQ domain separator: {domain!r}")
    if type(suite) is not str or suite not in ALLOWED_SUITES_BY_DOMAIN[domain]:
        raise Refused("SUITE_NOT_ALLOWED_FOR_DOMAIN", f"suite {suite!r} is not allowed for domain {domain!r}")


def lp(chunk: bytes) -> bytes:
    """Length-prefix ``chunk`` with a 4-byte big-endian unsigned length (D43 preimage rule)."""
    if not isinstance(chunk, (bytes, bytearray)):
        raise TypeError("chunk must be bytes")
    raw = bytes(chunk)
    if len(raw) > 0xFFFFFFFF:
        raise Refused("preimage_field_too_large", "length-prefixed field exceeds uint32")
    return struct.pack(">I", len(raw)) + raw


def build_preimage(
    domain_separator: str,
    algorithm_suite_id: str,
    policy_min_suite: str,
    kid: str,
    payload_sha256_hex: str,
) -> bytes:
    """Build the 5-field length-prefixed D43/D37A PQ preimage.

    Enforces ``1 <= len(domain_bytes) <= 256``, guaranteeing the leading byte is ``0x00`` and therefore
    disjoint from every 1.0 ``csl-cj/v0`` JSON object (which always starts with ``0x7B``).
    """
    check_domain_suite(domain_separator, algorithm_suite_id)
    check_domain_suite(domain_separator, policy_min_suite)
    if type(kid) is not str or not kid or not kid.isascii():
        raise Refused("invalid_key_id", "key id must be non-empty ASCII")
    if type(payload_sha256_hex) is not str or not _HEX64.fullmatch(payload_sha256_hex):
        raise Refused("invalid_payload_digest", "payload_sha256_hex must be 64 lowercase hex chars")
    domain_bytes = domain_separator.encode("utf-8")
    if not (1 <= len(domain_bytes) <= _MAX_DOMAIN_BYTES):
        raise Refused("unknown_pq_domain", "domain separator length out of bounds")
    return (
        lp(domain_bytes)
        + lp(algorithm_suite_id.encode("ascii"))
        + lp(policy_min_suite.encode("ascii"))
        + lp(kid.encode("utf-8"))
        + lp(bytes.fromhex(payload_sha256_hex))
    )
