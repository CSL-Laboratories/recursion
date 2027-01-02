"""Plugin loader (G2), core approval gate and connection breaker (O11), authority profiles (K3).

Candidate code for build-order item 9. In-process plugins are *not* contained: see
``loader.py`` and ``authority.py`` for what same-uid plugin code can still do.
"""

import sys
import types

__all__ = [
    "EFFECT_SCHEMA", "HOST", "MANIFEST_SCHEMA", "PERMISSIONS", "PROFILE_SCHEMA", "PROTOCOL",
    "PROTOCOL_VERSION", "SAME_UID_FALLBACK_POLICY", "SAME_UID_FALLBACK_POLICY_SOURCE",
    "TYPED_LIMITS", "ApprovalGate", "Authority", "CompromiseRecoveryCeremony", "ConnectionBreaker",
    "CoreHealth", "CoreService", "GilProbe", "Grant", "KeyRotationManager", "LoadedPlugin", "PluginLoader",
    "QuorumRevocationLog", "QuorumRevocationPolicy", "RecoveryPolicy", "Refused",
    "ReservedEffects", "RotationStatement", "TrustStore", "canonical", "check_effect", "create_breaker_store",
    "create_ledger", "create_lifecycle_store", "create_revocation_store", "effect_digest", "parse", "parse_manifest",
    "require_production_runtime", "runtime_report",
]

class _PluginSecurityModule(types.ModuleType):
    """Keep ``canonical`` bound to the exported function after a direct submodule import."""

    def __setattr__(self, name: str, value: object) -> None:
        if (
            name == "canonical"
            and isinstance(value, types.ModuleType)
            and value.__name__ == f"{self.__name__}.canonical"
        ):
            fn = getattr(value, "canonical", None)
            if fn is not None:
                self.__dict__.setdefault(name, fn)
                return
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _PluginSecurityModule


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name in {"EFFECT_SCHEMA", "ApprovalGate", "check_effect", "effect_digest"}:
        from .approval import EFFECT_SCHEMA, ApprovalGate, check_effect, effect_digest
    elif name in {"PROFILE_SCHEMA", "Authority", "create_ledger"}:
        from .authority import PROFILE_SCHEMA, Authority, create_ledger
    elif name in {"TYPED_LIMITS", "ConnectionBreaker", "create_breaker_store"}:
        from .breaker import TYPED_LIMITS, ConnectionBreaker, create_breaker_store
    elif name in {"canonical", "parse"}:
        from .canonical import canonical, parse
    elif name == "Refused":
        from .errors import Refused
    elif name in {
        "CompromiseRecoveryCeremony", "KeyRotationManager", "QuorumRevocationLog", "QuorumRevocationPolicy",
        "RecoveryPolicy", "RotationStatement", "create_lifecycle_store",
    }:
        from .key_lifecycle import (
            CompromiseRecoveryCeremony, KeyRotationManager, QuorumRevocationLog, QuorumRevocationPolicy,
            RecoveryPolicy, RotationStatement, create_lifecycle_store,
        )
    elif name in {"CoreHealth", "LoadedPlugin", "PluginLoader"}:
        from .loader import CoreHealth, LoadedPlugin, PluginLoader
    elif name in {
        "MANIFEST_SCHEMA", "PERMISSIONS", "Grant", "ReservedEffects", "TrustStore", "create_revocation_store",
        "parse_manifest",
    }:
        from .manifest import (
            MANIFEST_SCHEMA, PERMISSIONS, Grant, ReservedEffects, TrustStore, create_revocation_store,
            parse_manifest,
        )
    elif name in {"SAME_UID_FALLBACK_POLICY", "SAME_UID_FALLBACK_POLICY_SOURCE"}:
        from .policy import SAME_UID_FALLBACK_POLICY, SAME_UID_FALLBACK_POLICY_SOURCE
    elif name in {"HOST", "PROTOCOL", "PROTOCOL_VERSION", "CoreService"}:
        from .protocol import HOST, PROTOCOL, PROTOCOL_VERSION, CoreService
    elif name in {"GilProbe", "require_production_runtime", "runtime_report"}:
        from .runtime import GilProbe, require_production_runtime, runtime_report
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals().setdefault(name, locals()[name])


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
