"""Read-only preflight for subscription, local and API-key routes.

Accept a loaded route entry or its route mapping. Return only decisions, never
credentials, child environments, request headers, endpoints or launch arguments.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from recursion_core.routes import contract, local_serving_guard as guard, prompt_cache_plan as planner
from recursion_core.routes import serving_profile as sp
from recursion_core.subscription_routes import own_loop, policy
from recursion_core.subscription_routes.validated_launch import _mapping_snapshot


@dataclass(frozen=True, slots=True)
class LanePostureDecision:
    ok: bool
    lane: str
    code: str | None = None
    detail: str = ""
    profile_id: str | None = None
    strategy: str | None = None
    warnings: tuple[str, ...] = ()


_LANES = {"subscription": "subscription", "local": "local", "api_key": "byok", "byok": "byok"}
_PROFILE_IDS = {
    "anthropic": "anthropic_messages_v1", "openai": "openai_responses_v1",
    "chatgpt": "openai_responses_v1", "google": "gemini_context_cache_v1", "gemini": "gemini_context_cache_v1",
}
_NATIVE = {"claude_code": "anthropic", "codex": "openai"}


def _mapping(value):
    snapshot = _mapping_snapshot(value)
    if snapshot is None:
        raise ValueError("malformed mapping")
    return snapshot


def _lane(route, connection, profile, local_serving):
    engine = route.get("engine")
    if type(engine) is not str or not engine:
        return None
    kind = connection.get("kind")
    if "connection" in route and (type(kind) is not str or kind not in _LANES):
        return None
    declared = [obj[key] for obj, key in ((route, "lane"), (route, "auth"), (profile, "auth")) if key in obj]
    # The direct loop uses the route contract's subscription kind for a keyless
    # local connection. It can also authenticate to a local server with an API key.
    local = (local_serving is not None or "local_engine" in route or kind == "local"
             or route.get("lane") == "local" or engine in ("vllm", "sglang", "vllm-metal"))
    if local:
        if engine not in ("recursion_loop", "local", "vllm", "sglang", "vllm-metal") or profile:
            return None
        if kind == "subscription" and (engine != "recursion_loop" or "local_engine" not in route):
            return None
        declared.append("local")
    elif kind is not None:
        declared.append(kind)
    labels = {_LANES.get(label) for label in declared if type(label) is str}
    if len(labels) != 1 or not all(type(label) is str for label in declared):
        return None
    return labels.pop()


def _local(route, config):
    from recursion_core.child_env.egress_broker import EgressPolicy, EgressRefused, validate_egress
    from recursion_core.routes.engines.local_uds import resolve_local_profile

    if isinstance(config, Mapping):
        config = guard.ServingConfig(**_mapping(config))
    if not isinstance(config, guard.ServingConfig):
        return LanePostureDecision(False, "local", guard.E_LSG_RUNTIME)
    if route.get("tools") and not config.tools:
        config = replace(config, tools=route["tools"])
    decision = guard.check(config)
    if not decision.ok:
        return LanePostureDecision(False, "local", decision.code, decision.detail)
    runtime = "vllm" if config.runtime == "vllm-metal" else config.runtime
    kind = route.get("local_engine", runtime)
    try:
        local = resolve_local_profile(kind)
    except ValueError:
        return LanePostureDecision(False, "local", guard.E_LSG_RUNTIME)
    if local.engine_kind != runtime or route["engine"] not in ("recursion_loop", "local", runtime, config.runtime):
        return LanePostureDecision(False, "local", guard.E_LSG_RUNTIME)
    profile_id = local.serving_profile.profile_id
    if route.get("serving_profile", profile_id) not in (profile_id, kind):
        return LanePostureDecision(False, "local", "serving_profile_mismatch")
    for field in ("endpoint", "base_url"):
        if field in route:
            try:
                validate_egress(route[field], policy=EgressPolicy(allow_https=False, resolve_dns=False))
            except EgressRefused as exc:
                return LanePostureDecision(False, "local", exc.code, exc.cause)
    strategy = decision.rewrite_plan.strategy if decision.rewrite_plan else None
    return LanePostureDecision(True, "local", profile_id=profile_id, strategy=strategy, warnings=decision.warnings)


def _subscription(route, connection, profile, parent_env, probe, requirements, operator_home):
    engine = route["engine"]
    if set(connection) - {"kind", "id", "metered_per_model"} or route.get("headers"):
        return LanePostureDecision(False, "subscription", "subscription_route_refused", "unexpected_credentials")
    if engine in ("copilot", "nous"):
        # Keep all other fields so the own-loop allowlist sees token hints and unknown fields.
        spec = {k: v for k, v in route.items() if k not in ("lane", "connection")}
        if "kind" in connection:
            spec.setdefault("auth", connection["kind"])
        if engine == "copilot":
            own_loop.check_copilot_own_loop(spec, parent_env, has_copilot_login=probe)
            return LanePostureDecision(True, "subscription")
        decision = own_loop.check_nous_own_loop(spec, parent_env)
        return LanePostureDecision(True, "subscription", warnings=decision.warnings)
    if engine in _NATIVE:
        allowed = {"engine", "lane", "connection", "auth", "model", "provider", "limits", "serving_profile"}
        if engine == "claude_code":
            allowed.update(("bare", "api_key_helper", "billing_ack"))
        if (profile or route.get("provider", _NATIVE[engine]) != _NATIVE[engine]
                or set(route) - allowed):
            return LanePostureDecision(False, "subscription", "subscription_route_refused", "native_sign_in_only")
        if engine == "claude_code":
            from recursion_core.routes.claude_code import ClaudeCodeAdapter

            if route.get("bare", False) is not False:
                return LanePostureDecision(False, "subscription", contract.LAUNCH_REFUSED, "bare")
            ClaudeCodeAdapter._check_api_key_helper(route)
        return LanePostureDecision(True, "subscription", profile_id=_remote_profile(route, profile))

    home = route.get("home", route.get("route_home", ""))
    child = route.get("child_env", {"HOME": home})
    fields = {"engine", "connection", "lane", "profile", "route_home", "home", "child_env", "limits",
              "wrapper", "full_access_acknowledged", "serving_profile"}
    for key in route.keys() - fields:
        if key in profile and profile[key] != route[key]:
            return LanePostureDecision(False, "subscription", "subscription_route_refused", "profile_mismatch")
        profile[key] = route[key]
    if profile.get("auth") != "subscription":
        return LanePostureDecision(False, "subscription", "subscription_route_refused", "auth_not_subscription")
    decision = policy.check_route(
        engine, profile, child, route_home=home, parent_env=parent_env, operator_home=operator_home,
        requirements=requirements, wrapper=route.get("wrapper"),
        full_access_acknowledged=route.get("full_access_acknowledged", False),
    )
    return LanePostureDecision(True, "subscription", profile_id=_remote_profile(route, profile), warnings=decision.flags)


def _remote_profile(route, profile):
    provider = profile.get("provider", route.get("provider", _NATIVE.get(route["engine"])))
    profile_id = route.get("serving_profile", _PROFILE_IDS.get(provider))
    if profile_id is None and route["engine"] == "recursion_loop":
        profile_id = "openai_responses_v1"
    if profile_id is not None and (profile_id not in sp.PROFILES or sp.PROFILES[profile_id].serving_stack != "byok_api"):
        raise ValueError("invalid remote profile")
    return profile_id


def evaluate_lane_posture(route_entry, *, parent_env=None, local_serving=None, has_copilot_login=None,
                          requirements=None, operator_home=None) -> LanePostureDecision:
    """Validate one route with no launch, credential lookup or fallback to another lane."""
    lane = "unknown"
    try:
        entry = _mapping(route_entry)
        if "route" in entry:
            route = _mapping(entry.pop("route"))
            for key in entry.keys() - {"deadline_s", "binary"}:
                if key in route:
                    return LanePostureDecision(False, lane, "route_malformed")
                route[key] = entry[key]
        else:
            route = entry
        connection = _mapping(route.get("connection", {}))
        profile = _mapping(route.get("profile", {}))
        if local_serving is None:
            local_serving = route.get("local_serving_config")
        lane = _lane(route, connection, profile, local_serving) or "unknown"
        if lane == "unknown":
            return LanePostureDecision(False, lane, "invalid_lane")
        if "headers" in connection or "headers" in profile:
            return LanePostureDecision(False, lane, planner.HEADER_NOT_ALLOWED)
        if lane == "subscription":
            return _subscription(route, connection, profile, {} if parent_env is None else parent_env,
                                 has_copilot_login, requirements, operator_home)
        headers = route.get("headers", {})
        if not isinstance(headers, (Mapping, list, tuple)):
            return LanePostureDecision(False, lane, planner.HEADER_VALUE_REFUSED)
        planner.check_headers(headers)
        if lane == "local":
            return _local(route, local_serving)
        return LanePostureDecision(True, lane, profile_id=_remote_profile(route, profile))
    except planner.HeaderRefused as exc:
        return LanePostureDecision(False, lane, exc.code)
    except (policy.SubscriptionRouteRefused, own_loop.OwnLoopRouteRefused) as exc:
        return LanePostureDecision(False, lane, exc.code, exc.cause)
    except contract.RouteError as exc:
        return LanePostureDecision(False, lane, exc.code)
    except (AttributeError, KeyError, TypeError, ValueError, OSError, RuntimeError):
        return LanePostureDecision(False, lane, "route_malformed")
