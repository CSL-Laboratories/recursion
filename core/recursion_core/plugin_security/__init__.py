"""Plugin loader (G2), core approval gate and connection breaker (O11), authority profiles (K3).

Candidate code for build-order item 9. In-process plugins are *not* contained: see
``loader.py`` and ``authority.py`` for what same-uid plugin code can still do.
"""

import sys
import threading as _threading
import types

_LAZY_LOCK = _threading.RLock()
_MISSING = object()
_APPROVAL_NAMES = frozenset({"EFFECT_SCHEMA", "ApprovalGate", "check_effect", "effect_digest"})
_AUTHORITY_NAMES = frozenset({"PROFILE_SCHEMA", "Authority", "create_ledger"})
_BREAKER_NAMES = frozenset({"TYPED_LIMITS", "ConnectionBreaker", "create_breaker_store"})
_CANONICAL_NAMES = frozenset({"canonical", "parse"})
_LOADER_NAMES = frozenset({"CoreHealth", "LoadedPlugin", "PluginLoader"})
_MANIFEST_NAMES = frozenset({
    "MANIFEST_SCHEMA", "PERMISSIONS", "Grant", "ReservedEffects", "TrustStore", "create_revocation_store",
    "parse_manifest",
})
_POLICY_NAMES = frozenset({"SAME_UID_FALLBACK_POLICY", "SAME_UID_FALLBACK_POLICY_SOURCE"})
_PROTOCOL_NAMES = frozenset({"HOST", "PROTOCOL", "PROTOCOL_VERSION", "CoreService"})
_RUNTIME_NAMES = frozenset({"GilProbe", "require_production_runtime", "runtime_report"})
_LAZY_NAMES = (
    _APPROVAL_NAMES | _AUTHORITY_NAMES | _BREAKER_NAMES | _CANONICAL_NAMES | {"Refused"}
    | _LOADER_NAMES | _MANIFEST_NAMES | _POLICY_NAMES | _PROTOCOL_NAMES | _RUNTIME_NAMES
)

__all__ = [
    "EFFECT_SCHEMA", "HOST", "MANIFEST_SCHEMA", "PERMISSIONS", "PROFILE_SCHEMA", "PROTOCOL",
    "PROTOCOL_VERSION", "SAME_UID_FALLBACK_POLICY", "SAME_UID_FALLBACK_POLICY_SOURCE",
    "TYPED_LIMITS", "ApprovalGate", "Authority", "ConnectionBreaker",
    "CoreHealth", "CoreService", "GilProbe", "Grant", "LoadedPlugin", "PluginLoader", "Refused",
    "ReservedEffects", "TrustStore", "canonical", "check_effect", "create_breaker_store", "create_ledger",
    "create_revocation_store",
    "effect_digest",
    "parse", "parse_manifest", "require_production_runtime", "runtime_report",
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
                with _LAZY_LOCK:
                    self.__dict__.setdefault(name, fn)
                return
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _PluginSecurityModule


def __getattr__(name: str):
    """Resolve the public names on first access (PEP 562) to keep package import light."""
    if name not in _LAZY_NAMES:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _LAZY_LOCK:
        cached = globals().get(name, _MISSING)
        if cached is not _MISSING:
            return cached
    if name in _APPROVAL_NAMES:
        from .approval import EFFECT_SCHEMA, ApprovalGate, check_effect, effect_digest
    elif name in _AUTHORITY_NAMES:
        from .authority import PROFILE_SCHEMA, Authority, create_ledger
    elif name in _BREAKER_NAMES:
        from .breaker import TYPED_LIMITS, ConnectionBreaker, create_breaker_store
    elif name in _CANONICAL_NAMES:
        from .canonical import canonical, parse
    elif name == "Refused":
        from .errors import Refused
    elif name in _LOADER_NAMES:
        from .loader import CoreHealth, LoadedPlugin, PluginLoader
    elif name in _MANIFEST_NAMES:
        from .manifest import (
            MANIFEST_SCHEMA, PERMISSIONS, Grant, ReservedEffects, TrustStore, create_revocation_store,
            parse_manifest,
        )
    elif name in _POLICY_NAMES:
        from .policy import SAME_UID_FALLBACK_POLICY, SAME_UID_FALLBACK_POLICY_SOURCE
    elif name in _PROTOCOL_NAMES:
        from .protocol import HOST, PROTOCOL, PROTOCOL_VERSION, CoreService
    else:
        from .runtime import GilProbe, require_production_runtime, runtime_report
    value = locals()[name]
    with _LAZY_LOCK:
        return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
