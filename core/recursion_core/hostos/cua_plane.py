"""Capability boundaries for observation and desktop input.

An observer may be an IPC stub. Only the actuator receives the input executor.
A deployment supplies issuer pins, a trusted verifier, or both.
"""
from __future__ import annotations

import copy
import hmac
from collections.abc import Callable, Mapping
from typing import Any, Protocol

from recursion_core.hostos import cua_escrow as escrow

READ_ONLY_CDP_DOMAINS = frozenset({
    "DOMSnapshot.captureSnapshot", "DOM.describeNode", "Page.captureScreenshot",
})


class PerceptionProcess:
    def __init__(self, observer, *, cdp_reader=None):
        self._observe = observer.observe
        self._read = cdp_reader if cdp_reader is not None else getattr(observer, "cdp_read", None)

    def capture_frame(self, **options):
        return self.observe("screenshot", options)

    def read_accessibility_tree(self, **options):
        return self.observe("accessibility_tree", options)

    def cdp_read(self, method, params):
        if method not in READ_ONLY_CDP_DOMAINS or self._read is None:
            raise escrow.EscrowError("E_CUA_PERCEPTION_READONLY")
        if not isinstance(params, Mapping):
            raise escrow.EscrowError("E_CUA_SCHEMA_INVALID")
        return self._read(method, dict(params))

    def observe(self, action, args):
        if action not in ("screenshot", "accessibility_tree"):
            raise escrow.EscrowError("E_CUA_PERCEPTION_READONLY")
        if not isinstance(args, Mapping):
            raise escrow.EscrowError("E_CUA_SCHEMA_INVALID")
        return self._observe(action, dict(args))


class ActuatorProcess:
    def __init__(self, ledger: escrow.EscrowLedger,
                 executor: Callable[[str, dict[str, Any]], dict[str, Any]], *,
                 verifier=None, trusted_issuer_pubkeys=None, clock_ms=escrow.clock_ms,
                 check_budget_ms=escrow.CHECK_BUDGET_MS, expected_os: str | None = None):
        self.ledger, self._executor = ledger, executor
        self._verifier, self._clock, self._budget = verifier, clock_ms, check_budget_ms
        self._expected_os = expected_os
        self._trusted = (escrow._normalize_trusted_issuers(trusted_issuer_pubkeys)
                         if trusted_issuer_pubkeys is not None else None)

    def actuate(self, token: escrow.CapabilityToken, live_snapshot: Mapping[str, Any],
                action_args: Mapping[str, Any], *, healing_requested: bool = False) -> dict[str, Any]:
        if token is None:
            raise escrow.EscrowError("E_CUA_NO_ESCROW_TOKEN")
        if not isinstance(action_args, Mapping):
            raise escrow.EscrowError("E_CUA_SCHEMA_INVALID")
        try:
            token = copy.deepcopy(token)
            args = copy.deepcopy(dict(action_args))
        except (TypeError, ValueError, RecursionError) as exc:
            raise escrow.EscrowError("E_CUA_SCHEMA_INVALID") from exc
        escrow.verify_token_signature(token, verifier=self._verifier, trusted_issuer_pubkeys=self._trusted)
        escrow.enforce_healing_policy(token, healing_requested=healing_requested)
        key = token.cap_id
        with escrow._VERIFY_LOCK:
            self.ledger.dispatch(key)
            try:
                digest = escrow.params_digest(args)
                bare = digest.removeprefix("sha256:")
                if not (hmac.compare_digest(token.params_digest, digest)
                        or hmac.compare_digest(token.params_digest, bare)):
                    raise escrow.EscrowError("E_CUA_BAD_SIGNATURE", "action parameters differ")
                escrow.verify_five_layers(
                    token, live_snapshot, clock_ms=self._clock, budget_ms=self._budget,
                    expected_os=self._expected_os,
                )
            except BaseException as exc:
                reason = getattr(exc, "code", "verification interrupted")
                if reason == "E_CUA_TOKEN_EXPIRED":
                    self.ledger.forfeit(key, reason)
                else:
                    self.ledger.quarantine(key, reason)
                raise
        try:
            result = self._executor(token.action, args)
        except BaseException:
            with escrow._VERIFY_LOCK:
                if self.ledger.state_of(key) is escrow.EscrowState.TRANSIT:
                    self.ledger.forfeit(key, "executor interrupted")
            raise
        # If on_actuator_crash forfeited the token while the executor ran, commit raises
        # E_CUA_INVALID_TRANSITION so FORFEITED stays terminal instead of reporting success.
        with escrow._VERIFY_LOCK:
            self.ledger.commit(key)
        return result

    def on_actuator_crash(self, cap_id: str, reason: str = "sigkill") -> escrow.EscrowState:
        with escrow._VERIFY_LOCK:
            return self.ledger.forfeit(cap_id, reason)


class BackgroundCdpInput(Protocol):
    def dispatch(self, token: escrow.CapabilityToken, args: Mapping[str, Any]) -> None: ...


class HeadlessWaylandCompositor(Protocol):
    def capture_frame(self) -> bytes: ...


class HcuHook(Protocol):
    def review(self, token: escrow.CapabilityToken) -> bool: ...


class SecureCuaHook(Protocol):
    def authorize(self, token: escrow.CapabilityToken) -> bool: ...


class UcmHook(Protocol):
    def validate(self, snapshot: Mapping[str, Any]) -> bool: ...


class SpidesHook(Protocol):
    def inspect(self, snapshot: Mapping[str, Any]) -> bool: ...


class CobraHook(Protocol):
    def audit(self, cap_id: str, state: escrow.EscrowState) -> None: ...
