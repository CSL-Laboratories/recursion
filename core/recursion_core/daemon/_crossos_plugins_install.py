"""Stateless install.json parsing and signature verification implementations.

Private implementation module bound into ``recursion_core.daemon._crossos_plugins``
globals on facade load. Owns no module-level mutable state.
"""

from __future__ import annotations

import json

TYPE_CHECKING = False
if TYPE_CHECKING:
    import threading
    from typing import Any
    from recursion_core.plugin_security import PluginLoader

    _INSTALL_CACHE: dict[tuple[bytes, str], dict[str, Any]]
    _INSTALL_CACHE_LOCK: threading.Lock
    _INSTALL_CACHE_MAX: int


def _parse_install_bytes(raw: bytes | None, path_label: str) -> dict[str, Any]:
    """Parse and strictly validate ``install.json`` with full ``daemon.plugins.read_install`` parity."""
    from recursion_core.daemon.plugins import (
        SIGNER_KEY_ID_INVALID_TEXT, PluginRefused, _GRANT_KEYS, _INSTALL_KEYS, _registry_labels,
    )
    from recursion_core.plugin_security import Grant, Refused as SecurityRefused, ReservedEffects
    from recursion_core.plugin_security.manifest import GRANT_KEY_ID_RULES, PERMISSIONS_V1, SHOWN_VALUE_CHARS

    if raw is None:
        return {"trusted_keys": {}, "grants": {}, "reserved": ReservedEffects(),
                "authority_anchor": None, "registry_labels": {}}
    cache_key = (raw, path_label)
    cached = _INSTALL_CACHE.get(cache_key)
    if cached is not None:
        return {"trusted_keys": dict(cached["trusted_keys"]), "grants": dict(cached["grants"]),
                "reserved": cached["reserved"], "authority_anchor": cached["authority_anchor"],
                "registry_labels": dict(cached["registry_labels"])}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SecurityRefused("plugin_install_config_invalid", "not JSON") from None
    if not isinstance(data, dict) or set(data) - _INSTALL_KEYS:
        raise SecurityRefused("plugin_install_config_invalid", "unknown field")
    keys = data.get("trusted_keys", {})
    if not isinstance(keys, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in keys.items()):
        raise SecurityRefused("plugin_install_config_invalid", "trusted_keys")
    grants: dict[str, Grant] = {}
    listed = data.get("grants", [])
    if not isinstance(listed, list):
        raise SecurityRefused("plugin_install_config_invalid", "grants")
    for item in listed:
        if (
            not isinstance(item, dict)
            or set(item) - _GRANT_KEYS
            or not {"plugin_id", "artifact_sha256", "permissions"} <= set(item)
        ):
            raise SecurityRefused("plugin_install_config_invalid", "grant fields")
        perms, signer = item["permissions"], item.get("signer_key_id")
        generation = item.get("order_after_revocation_generation")
        if (
            not isinstance(item["plugin_id"], str)
            or not isinstance(item["artifact_sha256"], str)
            or not isinstance(perms, list)
            or any(p not in PERMISSIONS_V1 for p in perms)
            or type(item.get("unsigned_order_acknowledged", False)) is not bool
            or not (generation is None or type(generation) is int)
            or item["plugin_id"] in grants
        ):
            raise SecurityRefused("plugin_install_config_invalid", "grant value")
        refused = [name for name, rule in GRANT_KEY_ID_RULES.items() if not rule(item.get(name))]
        if "signer_key_id" in refused:
            raise SecurityRefused(
                "plugin_install_config_invalid",
                SIGNER_KEY_ID_INVALID_TEXT % (ascii(item["plugin_id"])[:SHOWN_VALUE_CHARS], path_label),
            )
        if refused:
            raise SecurityRefused("plugin_install_config_invalid", "grant value")
        grants[item["plugin_id"]] = Grant(
            item["plugin_id"], item["artifact_sha256"], signer, tuple(perms),
            item.get("unsigned_order_acknowledged", False), item.get("order_after_revoked_key"), generation,
            developer_key_id=item.get("developer_key_id"),
        )
    reserved = data.get("reserved", {})
    hosts = reserved.get("hosts", []) if isinstance(reserved, dict) else None
    prefixes = reserved.get("credential_prefixes", []) if isinstance(reserved, dict) else None
    if (
        not isinstance(reserved, dict)
        or set(reserved) - {"hosts", "credential_prefixes"}
        or not isinstance(hosts, list)
        or not isinstance(prefixes, list)
        or not all(isinstance(v, str) and v for v in [*hosts, *prefixes])
    ):
        raise SecurityRefused("plugin_install_config_invalid", "reserved")
    anchor = data.get("authority_anchor")
    if not (anchor is None or isinstance(anchor, str)):
        raise SecurityRefused("plugin_install_config_invalid", "authority_anchor")
    if not isinstance(data.get("pins", {}), dict):
        raise SecurityRefused("plugin_install_config_invalid", "pins")
    try:
        labels = _registry_labels(data.get("registry_labels", {}))
    except PluginRefused as exc:
        raise SecurityRefused(exc.code, exc.detail) from None
    parsed = {"trusted_keys": keys, "grants": grants,
              "reserved": ReservedEffects(frozenset(hosts), tuple(prefixes)),
              "authority_anchor": anchor, "registry_labels": labels}
    with _INSTALL_CACHE_LOCK:
        if cache_key not in _INSTALL_CACHE and len(_INSTALL_CACHE) >= _INSTALL_CACHE_MAX:
            _INSTALL_CACHE.pop(next(iter(_INSTALL_CACHE)))
        _INSTALL_CACHE[cache_key] = {"trusted_keys": dict(keys), "grants": dict(grants),
                                     "reserved": parsed["reserved"], "authority_anchor": anchor,
                                     "registry_labels": dict(labels)}
    return parsed


def _decode_and_verify_signature(
    dir_name: str, manifest_bytes: bytes, sig_bytes: bytes | None, loader: PluginLoader,
) -> tuple[Any, str]:
    from recursion_core.plugin_security._signature_policy import (
        REQUIRE_SIGNED, decode_signature_bytes, enforce_signature_policy,
    )

    if sig_bytes is None:  # signature_missing precedence: no verify call without a signature
        enforce_signature_policy(policy=REQUIRE_SIGNED, signature_present=False, trust_state="unsigned",
                                 reason="signature_missing", label=dir_name)
    sig = decode_signature_bytes(sig_bytes, label=dir_name)
    parsed_manifest, trust_state, _kid, reason = loader.verify_signed_manifest(manifest_bytes, sig)
    enforce_signature_policy(policy=REQUIRE_SIGNED, signature_present=True, trust_state=trust_state,
                             reason=reason, label=dir_name)
    return parsed_manifest, sig
