"""Fail-closed Control MCP dispatchers for Computer-Use and cross-OS host persistence.

* ``ComputerUseBridge``: daemon-side MCP dispatcher for ``ext.computer_use`` enforcing
  ``CoreHealth``, ``ConnectionBreaker``, explicit ``allow_observe`` opt-in for read-only
  observation, and cryptographically bound ``ApprovalGate`` approval for every mutating
  desktop input action. Never raises out of ``call(params)``.
* ``dispatch_host_persistence``: strictly read-only daemon-side MCP dispatcher for
  ``ext.host.persistence`` exposing cross-OS capability descriptors (``describe``) and
  pure in-memory non-executing service plans (``plan_service``) with zero disk I/O.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
import sys
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from recursion_core.control.mcp._ext_host_config import (
    COMPUTER_USE_CONNECTION, ComputerUseConfig, validate_connection_id,
)
from recursion_core.control.mcp._ext_recovery import bounded_text, exception_text, ext_errors, snapshot_json
from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.hostos.computer_use import (
    ALL_ACTIONS, MUTATING_ACTIONS, OBSERVE_ACTIONS, ActionBudget, ComputerUseBackend,
    ComputerUseDriver, ComputerUseError, HostDesktopBackend,
)
from recursion_core.hostos.persistence import (
    PersistenceRefused, normalize_platform, persistence_for,
)
from recursion_core.plugin_security import (
    EFFECT_SCHEMA, ApprovalGate, ConnectionBreaker, CoreHealth,
    Refused as SecurityRefused, canonical as security_canonical,
)

__all__ = [
    "COMPUTER_USE_CONNECTION", "COMPUTER_USE_DEFAULT_SCOPE", "COMPUTER_USE_EFFECT_KIND",
    "COMPUTER_USE_PLUGIN_ID", "ComputerUseBridge", "build_computer_use_effect",
    "computer_use_arguments_digest", "dispatch_host_persistence", "mcp_host_status_snapshot",
]

COMPUTER_USE_PLUGIN_ID = "recursion.computer_use"
COMPUTER_USE_EFFECT_KIND = "computer_use.input"
COMPUTER_USE_DEFAULT_SCOPE: dict[str, str] = {
    "account": "local", "venue": "desktop", "contract_family": "computer_use",
    "adapter": "hostos", "environment": "local",
}
_ALLOWED_PLATFORMS = frozenset({"linux", "darwin", "win32"})
_MAX_RESULT_BYTES = MAX_FRAME_BYTES - 16_384
_MAX_PLAN_TEXT = 4096  # the advertised schema's bound on a path


def computer_use_arguments_digest(arguments: Mapping[str, Any]) -> str:
    """Return the canonical SHA-256 hex digest of normalized computer-use arguments."""

    return hashlib.sha256(security_canonical(dict(arguments))).hexdigest()


def build_computer_use_effect(
    *, action: str, arguments: Mapping[str, Any], run_id: str,
    connection: str = COMPUTER_USE_CONNECTION, plugin_id: str = COMPUTER_USE_PLUGIN_ID,
    scope: Mapping[str, str] | None = None, currency: str = "USD", amount_minor: int = 0,
    extra_payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a canonical ``csl-effect/vNext`` dict cryptographically bound to ``arguments``."""

    payload: dict[str, Any] = dict(extra_payload or {})
    payload["action"] = action
    payload["arguments_sha256"] = computer_use_arguments_digest(arguments)
    return {
        "schema": EFFECT_SCHEMA, "kind": COMPUTER_USE_EFFECT_KIND, "plugin_id": plugin_id,
        "run_id": run_id, "connection": connection,
        "scope": dict(COMPUTER_USE_DEFAULT_SCOPE if scope is None else scope),
        "currency": currency, "amount_minor": amount_minor, "payload": payload,
    }


def _err(code: str, reason: str, detail: str = "", *, kind: str = "computer_use_refused") -> dict[str, Any]:
    out: dict[str, Any] = {"code": code, "reason": reason, "errors": ext_errors(kind, reason)}
    return {**out, "detail": bounded_text(detail)} if detail else out


def _scope_deny(reason: str, detail: str = "", *, kind: str = "computer_use_refused") -> dict[str, Any]:
    return _err("scope_refused", reason, detail, kind=kind)


def _invalid_answer(reason: str, detail: str = "", *, kind: str = "computer_use_invalid") -> dict[str, Any]:
    return _err("request_invalid", reason, detail, kind=kind)


def _map_driver_error(exc: ComputerUseError) -> dict[str, Any]:
    if exc.code == "request_invalid":
        return _invalid_answer(exc.reason, exc.detail)
    code = exc.code if exc.code in ("unavailable", "engine_error") else "scope_refused"
    return _err(code, exc.reason, exc.detail)


def _exact_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:  # bool("no") is True, which would switch desktop observation on
        raise ValueError(f"{name} must be a boolean")
    return value


class ComputerUseBridge:
    """Fail-closed daemon MCP dispatcher for ``ext.computer_use``."""

    def __init__(
        self, *, backend: ComputerUseBackend | None = None, allow_observe: bool = False,
        health: CoreHealth | None = None, gate: ApprovalGate | None = None,
        breaker: ConnectionBreaker | None = None, connection: str = COMPUTER_USE_CONNECTION,
        max_steps: int = 200, max_actions_per_minute: int = 60, clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._lock, self._budget_gate_lock, self._action_lock = threading.RLock(), threading.Lock(), threading.Lock()
        self._clock = clock
        self._health = CoreHealth() if health is None else health
        self._health_bound = health is not None
        self._gate, self._breaker = gate, breaker
        self._connection = validate_connection_id(connection)
        self._explicit_backend = backend is not None
        self._configured = _exact_bool(allow_observe, "allow_observe") or backend is not None or gate is not None
        self._host_persistence_status: Callable[[], dict[str, Any]] | None = None
        self._driver = ComputerUseDriver(
            HostDesktopBackend() if backend is None else backend,
            allow_observe=allow_observe,
            budget=ActionBudget(max_steps=max_steps, max_actions_per_minute=max_actions_per_minute, clock=clock),
        )

    def bind_host_persistence(self, status_provider: Callable[[], dict[str, Any]] | None) -> None:
        with self._lock:
            self._host_persistence_status = status_provider if callable(status_provider) else None

    @property
    def is_configured(self) -> bool:
        with self._lock: return self._configured

    @property
    def health(self) -> CoreHealth:
        with self._lock: return self._health

    def configure(
        self, *, backend: ComputerUseBackend | None = None, allow_observe: bool | None = None,
        health: CoreHealth | None = None, gate: ApprovalGate | None = None,
        breaker: ConnectionBreaker | None = None, connection: str | None = None,
        max_steps: int | None = None, max_actions_per_minute: int | None = None,
    ) -> None:
        if connection is not None:
            validate_connection_id(connection)
        with self._action_lock, self._lock:
            # Whatever can refuse runs first, so a refused call leaves no new gate, breaker or connection behind.
            cur_backend = self._driver.backend if backend is None else backend
            cur_obs = self._driver.allow_observe if allow_observe is None else _exact_bool(allow_observe, "allow_observe")
            cur_budget = self._driver.budget
            if max_steps is not None or max_actions_per_minute is not None:
                snap = cur_budget.snapshot()
                cur_budget = ActionBudget(
                    max_steps=snap["max_steps"] if max_steps is None else max_steps,
                    max_actions_per_minute=snap["max_actions_per_minute"] if max_actions_per_minute is None else max_actions_per_minute,
                    clock=self._clock,
                )
            self._driver = ComputerUseDriver(cur_backend, allow_observe=cur_obs, budget=cur_budget)
            if health is not None:
                self._health, self._health_bound = health, True
            if gate is not None:
                self._gate = gate
            if breaker is not None:
                self._breaker = breaker
            if connection is not None:
                self._connection = connection
            if backend is not None:
                self._explicit_backend = True
            self._configured = True

    def apply_production_config(self, cfg: ComputerUseConfig) -> bool:
        if not isinstance(cfg, ComputerUseConfig):
            raise TypeError("cfg must be a ComputerUseConfig")
        candidate_backend: HostDesktopBackend | None = None
        if cfg.enabled:
            with self._lock:
                needs_default_backend = not self._explicit_backend
            if needs_default_backend:
                if cfg.explicit_bounds:
                    candidate_backend = HostDesktopBackend(
                        width=cfg.width, height=cfg.height, timeout_s=cfg.timeout_s, native_desktop=True,
                    )
                else:
                    candidate_backend = HostDesktopBackend(timeout_s=cfg.timeout_s, native_desktop=True)
                    with contextlib.suppress(ComputerUseError):
                        candidate_backend.query_screen_size()
        with self._action_lock, self._lock:
            if not cfg.enabled:
                self._driver = ComputerUseDriver(self._driver.backend, allow_observe=False, budget=self._driver.budget)
                self._configured = False
                return False
            if self._explicit_backend:
                backend = self._driver.backend
            elif candidate_backend is not None:
                backend = candidate_backend
            else:
                backend = HostDesktopBackend(
                    width=cfg.width, height=cfg.height, timeout_s=cfg.timeout_s, native_desktop=True,
                )
            budget = ActionBudget(max_steps=cfg.max_steps, max_actions_per_minute=cfg.max_actions_per_minute, clock=self._clock)
            self._connection = cfg.connection
            self._driver = ComputerUseDriver(backend, allow_observe=cfg.allow_observe, budget=budget)
            self._configured = True
            return True

    def bind_plugin_host(self, plugin_host: Any) -> None:
        if plugin_host is None:
            return
        with self._lock:
            host_health = getattr(plugin_host, "health", None)
            if isinstance(host_health, CoreHealth):
                self._health, self._health_bound = host_health, True
            host_gate = getattr(plugin_host, "gate", None)
            if self._gate is None and isinstance(host_gate, ApprovalGate):
                self._gate = host_gate
            host_core = getattr(plugin_host, "core", None)
            host_breaker = getattr(host_core, "_breaker", None) if host_core is not None else None
            if self._breaker is None and isinstance(host_breaker, ConnectionBreaker):
                self._breaker = host_breaker

    def bind_control(self, control: Any) -> None:
        if control is None:
            return
        self.bind_plugin_host(getattr(control, "plugins", None))
        with self._lock:
            if self._breaker is None:
                for raw_b in (getattr(control, "breaker", None), getattr(control, "_breaker", None)):
                    cand = raw_b if isinstance(raw_b, ConnectionBreaker) else getattr(raw_b, "_stored", None)
                    if isinstance(cand, ConnectionBreaker):
                        self._breaker = cand
                        break
            ctrl_health = getattr(control, "health", None)
            if not self._health_bound and isinstance(ctrl_health, CoreHealth):
                self._health, self._health_bound = ctrl_health, True
            ctrl_gate = getattr(control, "gate", None)
            if self._gate is None and isinstance(ctrl_gate, ApprovalGate):
                self._gate = ctrl_gate
            if self._host_persistence_status is None:
                ctrl_hp = getattr(control, "host_persistence_status", None)
                if callable(ctrl_hp):
                    self._host_persistence_status = ctrl_hp

    def status(self) -> dict[str, Any]:
        with self._lock:
            driver, healthy, configured = self._driver, (self._health.poisoned is None), self._configured
            gate_ready, breaker_ready, conn = (self._gate is not None), (self._breaker is not None), self._connection
            hp_provider = self._host_persistence_status
        host_info = mcp_host_status_snapshot(None, hp_provider)
        return {
            "enabled": configured, "connection": conn, "backend": driver.backend.capabilities(),
            "allow_observe": driver.allow_observe, "approval_gate_configured": gate_ready,
            "breaker_configured": breaker_ready, "healthy": healthy,
            "budget": driver.budget.snapshot(), "host_persistence": host_info,
        }

    def _check_breaker(self, params: Mapping[str, Any], effect: Mapping[str, Any] | None) -> dict[str, Any] | None:
        # The call and its effect may each name a run and a connection: neither name hides the other, and one
        # that is present but is not an exact non-empty str is refused, breaker or not, never read as absent.
        runs: list[str | None] = []
        conns: list[str | None] = []
        for source in (params, {} if effect is None else effect):
            run_id, conn = source.get("run_id"), source.get("connection")
            if "run_id" in source and (type(run_id) is not str or not run_id):
                return _invalid_answer("run_id_invalid", "run_id must be a non-empty string")
            if "connection" in source and (type(conn) is not str or not conn):
                return _invalid_answer("invalid_argument", "connection must be a non-empty string")
            runs.append(run_id)
            conns.append(conn)
        with self._lock:
            breaker, default_conn = self._breaker, self._connection
        if breaker is None:
            return None
        try:
            if breaker.tripped(default_conn):
                return _scope_deny("connection_tripped", f"connection {default_conn} is tripped")
            if effect is not None and effect.get("plugin_id") != COMPUTER_USE_PLUGIN_ID:
                return _scope_deny("effect_plugin_mismatch", "effect plugin_id must match recursion.computer_use")
            call_conn = conns[0] or conns[1] or default_conn
            effect_conn = conns[1] or (default_conn if runs[1] else call_conn)
            for run_id, conn in dict.fromkeys(((runs[0], call_conn), (runs[1] or runs[0], effect_conn))):
                if run_id is not None:
                    breaker.check(run_id, conn, COMPUTER_USE_PLUGIN_ID)
                elif conn != default_conn and breaker.tripped(conn):
                    return _scope_deny("connection_tripped", f"connection {conn} is tripped")
        except SecurityRefused as exc:
            return _scope_deny(exc.code, exc.detail)
        return None

    def _validate_approval_envelope(
        self, action: str, normalized_args: Mapping[str, Any],
        params: Mapping[str, Any], effect: Mapping[str, Any] | None,
    ) -> tuple[ApprovalGate | None, str | None, dict[str, Any] | None]:
        with self._lock:
            gate, configured = self._gate, self._configured
        if gate is None:
            return None, None, _scope_deny("approval_gate_unconfigured", "ApprovalGate required for mutating computer-use actions")
        if not configured:
            return None, None, _scope_deny("computer_use_disabled", "computer-use is disabled; enable via config or env")
        approval_id = params.get("approval_id")
        if type(approval_id) is not str or not approval_id or effect is None:
            return None, None, _scope_deny("approval_required", "approval_id and effect are required")
        if effect.get("plugin_id") != COMPUTER_USE_PLUGIN_ID:
            return None, None, _scope_deny("effect_plugin_mismatch", f"expected plugin_id {COMPUTER_USE_PLUGIN_ID}")
        if effect.get("kind") != COMPUTER_USE_EFFECT_KIND:
            return None, None, _scope_deny("effect_kind_mismatch", f"expected effect kind {COMPUTER_USE_EFFECT_KIND}")
        try:
            expected_digest = computer_use_arguments_digest(normalized_args)
        except SecurityRefused as exc:
            return None, None, _scope_deny(exc.code, exc.detail)
        payload = effect.get("payload")
        if (
            type(payload) is not dict or payload.get("action") != action
            or type(payload.get("arguments_sha256")) is not str
            or not secrets.compare_digest(payload["arguments_sha256"], expected_digest)
        ):
            return None, None, _scope_deny("effect_arguments_mismatch", "effect payload must bind action and arguments_sha256")
        return gate, approval_id, None

    def _take_approval_and_budget(
        self, driver: ComputerUseDriver, gate: ApprovalGate, action: str,
        approval_id: str, effect: Mapping[str, Any],
    ) -> tuple[str | None, dict[str, int] | None, dict[str, Any] | None]:
        with self._budget_gate_lock:
            try:
                driver.preflight(action)
            except ComputerUseError as exc:
                return None, None, _map_driver_error(exc)
            try:
                digest = gate.take(approval_id, dict(effect))
                if gate.is_vetoed(digest):
                    return None, None, _scope_deny("approval_vetoed", "approval digest was vetoed")
            except SecurityRefused as exc:
                return None, None, _scope_deny(exc.code, exc.detail)
            try:
                budget_state = driver.consume_budget()
            except ComputerUseError as exc:
                return None, None, _map_driver_error(exc)
            return digest, budget_state, None

    def _check_health(self) -> dict[str, Any] | None:
        try:
            with self._lock:
                health = self._health
            health.require_healthy()
        except SecurityRefused as exc:
            return _scope_deny(exc.code, exc.detail)
        return None

    def _call_inner(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(params, Mapping):
            return _invalid_answer("invalid_argument", "params must be an object")
        health_denied = self._check_health()
        if health_denied is not None:
            return health_denied

        action = params.get("action")
        if type(action) is not str or not action:
            return _invalid_answer("unknown_action", "action must be a non-empty string")
        if action == "status":
            return {"code": "ok", "action": "status", **self.status()}
        if action not in ALL_ACTIONS:
            return _invalid_answer("unknown_action", f"unsupported computer-use action {bounded_text(action, 64)!r}")

        raw_args, effect = params.get("arguments"), params.get("effect")
        if raw_args is not None and type(raw_args) is not dict:
            return _invalid_answer("invalid_argument", "arguments must be an object")
        if effect is not None and type(effect) is not dict:
            return _invalid_answer("invalid_argument", "effect must be an object")
        # The caller may still hold both objects: the gate must take exactly what was checked against the action.
        try:
            raw_args, effect = snapshot_json(raw_args), snapshot_json(effect)
        except (ValueError, RuntimeError) as exc:  # a bad run or connection name keeps its own refusal
            return self._check_breaker(params, effect) or _invalid_answer(
                "invalid_argument", f"arguments and effect {exc}")

        with self._lock:
            driver, configured, gate_present = self._driver, self._configured, (self._gate is not None)
        try:
            normalized = driver.normalize(action, raw_args)
        except ComputerUseError as exc:
            return _map_driver_error(exc)

        if action in MUTATING_ACTIONS and gate_present and not configured:
            return _scope_deny("computer_use_disabled", "computer-use is disabled; enable via config or env")

        breaker_denied = self._check_breaker(params, effect)
        if breaker_denied is not None:
            return breaker_denied

        if action in OBSERVE_ACTIONS:
            with self._budget_gate_lock:
                try:
                    budget_state = driver.reserve_observe_budget(action)
                except ComputerUseError as exc:
                    return _map_driver_error(exc)
            with self._lock:
                if self._driver is not driver or not self._driver.allow_observe:
                    return _scope_deny("observe_disabled", "observation disabled during call")
            try:
                result = driver.run_observe_unlocked(action, normalized)
            except ComputerUseError as exc:
                return _map_driver_error(exc)
            return self._check_json_size({
                "code": "ok", "action": action, "backend": driver.backend.backend_name,
                "budget": budget_state, "result": result,
            })

        if action not in MUTATING_ACTIONS:
            return _invalid_answer("unknown_action", f"unsupported computer-use action {action!r}")
        gate, approval_id, envelope_denied = self._validate_approval_envelope(action, normalized, params, effect)
        if envelope_denied is not None or gate is None or approval_id is None or effect is None:
            return envelope_denied if envelope_denied is not None else _scope_deny("approval_required", "approval required")
        try:
            with self._action_lock:
                health_denied = self._check_health()
                if health_denied is not None:
                    return health_denied
                with self._lock:
                    cur_driver = self._driver
                if cur_driver is not driver:
                    driver = cur_driver
                    normalized = driver.normalize(action, raw_args)
                gate, approval_id, env_denied = self._validate_approval_envelope(action, normalized, params, effect)
                if env_denied is not None or gate is None or approval_id is None:
                    return env_denied if env_denied is not None else _scope_deny("approval_required", "approval required")
                breaker_denied = self._check_breaker(params, effect)
                if breaker_denied is not None:
                    return breaker_denied
                approval_digest, budget_state, preflight_denied = self._take_approval_and_budget(
                    driver, gate, action, approval_id, effect,
                )
                if preflight_denied is not None or approval_digest is None or budget_state is None:
                    return preflight_denied if preflight_denied is not None else _scope_deny("approval_required", "approval required")
                if gate.is_vetoed(approval_digest):
                    return _scope_deny("approval_vetoed", "approval digest was vetoed")
                result = driver.run_mutating_unlocked(action, normalized)
        except ComputerUseError as exc:
            return _map_driver_error(exc)
        return self._check_json_size({
            "code": "ok", "action": action, "backend": driver.backend.backend_name,
            "approval_digest": approval_digest, "budget": budget_state, "result": result,
        })

    @staticmethod
    def _check_json_size(answer: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(answer, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(encoded) > _MAX_RESULT_BYTES:
            return _scope_deny("result_too_large", f"response exceeds {_MAX_RESULT_BYTES} bytes")
        return answer

    def call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        """Dispatch one ``ext.computer_use`` call; never raises out to the daemon."""

        try:
            return self._call_inner(params)
        except Exception as exc:  # noqa: BLE001 - daemon stays alive on driver failures
            return _err("engine_error", "computer_use_error", exception_text(exc))
        except BaseException as exc:  # noqa: BLE001 - contain SystemExit/KeyboardInterrupt safely
            if isinstance(exc, SystemExit):
                with self._lock:
                    self._health.poison("computer_use_fatal_exit")
            return _scope_deny("computer_use_fatal_exit", exception_text(exc))


_MCP_SAFE_LIVE_STATUS_FLAGS = ("lock_held", "lock_lost", "state_root_verified", "state_root_repaired")
_MCP_SAFE_LIVE_STATUS_CODES = ("lock_owner", "unavailable_reason")
_STATUS_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)  # one code word: no path or SID has this form


def _safe_live_status(live: Mapping[str, Any]) -> dict[str, Any]:
    """The live values an MCP reader may see: exact flags and code words; ``ValueError`` for any other value."""

    out: dict[str, Any] = {}
    for key in _MCP_SAFE_LIVE_STATUS_FLAGS + _MCP_SAFE_LIVE_STATUS_CODES:
        value = live.get(key)
        if value is None:
            continue
        if key in _MCP_SAFE_LIVE_STATUS_FLAGS:
            safe = type(value) is bool
        else:
            safe = type(value) is str and _STATUS_CODE_RE.fullmatch(value) is not None
        if not safe:
            raise ValueError(f"{key} is not a safe status value")
        out[key] = value
    return out


def mcp_host_status_snapshot(
    platform: str | None,
    status_provider: Callable[[], dict[str, Any]] | None,
) -> dict[str, Any]:
    """Project live host persistence state for MCP readers without leaking SIDs/UIDs or host paths."""
    backend = persistence_for(platform)
    out = backend.describe_host()
    defaults: dict[str, Any] = {
        "lock_held": False,
        "lock_owner": None,
        "lock_lost": False,
        "state_root_verified": False,
        "state_root_repaired": False,
        "unavailable_reason": None,
    }
    current_plat = normalize_platform(sys.platform)
    if status_provider is not None and (platform is None or platform == current_plat):
        try:
            live = status_provider()
            if isinstance(live, dict) and live.get("platform") == out["platform"]:
                defaults.update(_safe_live_status(live))
        except (Exception, SystemExit):  # noqa: BLE001 - status readers must never crash MCP discovery/status
            defaults["unavailable_reason"] = "status_provider_error"
    out.update(defaults)
    return out


def dispatch_host_persistence(
    params: Mapping[str, Any] | None,
    *,
    status_provider: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Dispatch one strictly read-only ``ext.host.persistence`` request; never touches disk or raises."""

    try:
        payload: Mapping[str, Any] = {} if params is None else params
        if not isinstance(payload, Mapping):
            return _invalid_answer("invalid_argument", "params must be an object", kind="host_persistence_refused")
        action = payload.get("action", "describe")
        if type(action) is not str or action not in ("describe", "status", "plan_service"):
            return _invalid_answer(
                "unknown_action",
                "action must be 'describe', 'status', or 'plan_service'",
                kind="host_persistence_refused",
            )
        platform = payload.get("platform")
        if platform is not None and (type(platform) is not str or platform not in _ALLOWED_PLATFORMS):
            return _invalid_answer("platform_invalid", "platform must be 'linux', 'darwin', or 'win32'", kind="host_persistence_refused")
        if action == "describe":
            return {"code": "ok", "action": "describe", "host": persistence_for(platform).describe_host()}
        if action == "status":
            return {"code": "ok", "action": "status", "host": mcp_host_status_snapshot(platform, status_provider)}
        backend = persistence_for(platform)
        svc_action = payload.get("service_action", "install")
        if type(svc_action) is not str:
            return _invalid_answer("action", "service_action must be a string", kind="host_persistence_refused")
        kwargs = {k: payload[k] for k in ("state_home", "log_dir", "local_appdata", "user_sid", "label", "uid")
                  if k in payload and payload[k] is not None}
        if any(isinstance(v, str) and len(v) > _MAX_PLAN_TEXT for v in kwargs.values()):  # a plan repeats each path
            return _invalid_answer("invalid_argument", f"plan_service text must be at most {_MAX_PLAN_TEXT} characters",
                                   kind="host_persistence_refused")
        return {"code": "ok", "action": "plan_service", "plan": backend.plan_service(svc_action, **kwargs).to_dict()}
    except PersistenceRefused as exc:
        code = exc.code if exc.code in ("request_invalid", "unavailable") else "scope_refused"
        return _err(code, exc.reason, exc.detail, kind="host_persistence_refused")
    except BaseException as exc:  # noqa: BLE001 - daemon stays alive
        return _err("engine_error", "host_persistence_error", exception_text(exc), kind="host_persistence_refused")
