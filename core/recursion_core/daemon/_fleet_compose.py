"""Multi-CLI fleet adapter and route-loading helpers for ``daemon.control_adapter``."""

from __future__ import annotations

import math
import os
from collections.abc import Mapping
from contextlib import ExitStack

from recursion_core.daemon._in_process_launcher import IN_PROCESS_ENGINES, InProcessLoopLauncher, is_in_process_engine


def _entry_option(entry, *keys):
    if not isinstance(entry, dict):
        return None
    for key in keys:
        if key in entry and entry[key] is not None:
            return entry[key]
    route = entry.get('route')
    if isinstance(route, dict):
        for key in keys:
            if key in route and route[key] is not None:
                return route[key]
    return None


def parse_routes_data(data, *, wired_engines, default_wired, error_cls):
    """Validate parsed ``routes.json`` data against ``wired_engines`` and build route entries."""
    routes = data.get('routes') if isinstance(data, dict) else None
    if not isinstance(routes, dict):
        raise error_cls('routes file has no "routes" object')
    allowed = default_wired if wired_engines is None else tuple(wired_engines)
    if wired_engines is not None and allowed != tuple(default_wired):
        allowed = allowed + tuple(name for name in sorted(IN_PROCESS_ENGINES) if name not in allowed)
    out = {}
    for engine, entry in routes.items():
        if engine not in allowed or not isinstance(entry, dict):
            if allowed == default_wired:
                raise error_cls(f'route {engine!r}: only claude_code and codex are wired')
            raise error_cls(f'route {engine!r}: engine is not wired')
        deadline = entry.get('deadline_s')
        if isinstance(deadline, bool) or not isinstance(deadline, (int, float)) or deadline <= 0:
            raise error_cls(f'route {engine}: deadline_s')
        try:
            seconds = float(deadline)
        except OverflowError:
            raise error_cls(f'route {engine}: deadline_s') from None
        if not math.isfinite(seconds):  # json.loads reads NaN and Infinity; neither is a deadline
            raise error_cls(f'route {engine}: deadline_s')
        binary = entry.get('binary')
        if binary is not None and not (isinstance(binary, str) and os.path.isabs(binary)):
            raise error_cls(f'route {engine}: binary must be an absolute path')
        route = {k: v for k, v in entry.items() if k not in ('deadline_s', 'binary')}
        route['engine'] = engine
        out[engine] = {'route': route, 'deadline_s': seconds, 'binary': binary}
    return out


def wired_engines_for(wired_engines, routes, *, default_wired):
    """Include configured in-process engines for composed daemons without altering bare defaults."""
    names = default_wired if wired_engines is None else tuple(wired_engines)
    if wired_engines is not None and names != tuple(default_wired) and isinstance(routes, dict):
        extras = tuple(eng for eng in sorted(IN_PROCESS_ENGINES) if eng in routes and eng not in names)
        return names + extras
    return names


def make_fleet_launcher(daemon, manager, state_dir, production_cls, guarded_cls):
    """Return an engine -> launcher factory for production, guarded, or in-process engines."""
    def factory(engine):
        if is_in_process_engine(engine):
            return InProcessLoopLauncher(engine, daemon=daemon, manager=manager, state_dir=state_dir)
        from recursion_core.child_env import profile_for as child_env_profile_for

        if child_env_profile_for(engine) is not None:
            return production_cls(engine, daemon, manager, state_dir)
        return guarded_cls(engine, daemon, manager, state_dir)
    return factory


def _in_process_options(entry):
    options = {}
    for key in ('endpoint', 'local_engine', 'serving_profile', 'max_turns'):
        val = _entry_option(entry, key)
        if val is not None:
            options[key] = val
    return options


def build_engine_adapters(hooks, routes, launcher_factory, clock, credentials, environ):
    """Build one route adapter per registered factory in ``hooks.engines`` order.

    Seeded adapters keep their exact order when no extra engines are registered; any fleet engine
    registered via ``routes.driver_hooks`` (or another registrant) is constructed through its factory,
    forwarding optional ``binary`` and JSON wrapper/Antigravity pin metadata when present. Composed
    daemons also wire configured in-process engines (``recursion_loop``) automatically from ``routes``.
    """
    adapters = {}
    for engine, factory in hooks.engines.items():
        entry = routes.get(engine)
        engine_launcher = launcher_factory(engine)
        options = {}
        if isinstance(entry, dict) and entry.get('binary'):
            options['binary'] = entry['binary']
        if engine in ('pi', 'hermes'):
            raw_wrapper = _entry_option(entry, 'wrapper')
            if raw_wrapper is not None:
                options['wrapper'] = raw_wrapper
        elif engine == 'cursor':
            raw_pin = _entry_option(entry, 'wrapper', 'pin')
            if raw_pin is not None:
                options['pin'] = raw_pin
        elif engine == 'antigravity':
            raw_pin = _entry_option(entry, 'antigravity_pin', 'pin')
            if raw_pin is not None:
                options['pin'] = raw_pin
        elif engine == 'recursion_loop':
            options.update(_in_process_options(entry))
        adapters[engine] = factory(engine_launcher, clock, credentials, environ, **options)
    if len(hooks.engines.names()) > 2 and isinstance(routes, dict):
        from recursion_core.routes.driver_hooks import DIRECT_LOOP_FACTORIES

        for engine in sorted(IN_PROCESS_ENGINES):
            if engine in routes and engine not in adapters and engine in DIRECT_LOOP_FACTORIES:
                entry = routes.get(engine)
                adapters[engine] = DIRECT_LOOP_FACTORIES[engine](
                    launcher_factory(engine), clock, credentials, environ, **_in_process_options(entry),
                )
    return adapters


E_FLEET_QUOTA_LOCK = "E_FLEET_QUOTA_LOCK"
E_ZDR_LORA_COLOCATION = "E_ZDR_LORA_COLOCATION"


class FleetComposeError(RuntimeError):
    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _config_getter(cfg):
    get = getattr(cfg, "get", None)
    return get if callable(get) else lambda key, default=None: getattr(cfg, key, default)


def check_zdr_lora_slot(serving_cfg_or_dict):
    get = _config_getter(serving_cfg_or_dict)
    if get("zdr") or get("zdr_tenant") or get("regulated_zdr") or get("zdr_required"):
        dedicated = get("dedicated_lora_slot") is True or get("lora_slot") == "dedicated"
        shared = get("shared_lora_slot") or get("lora_slot_shared") or get("colocated")
        if not dedicated or shared or get("lora_slot") in ("shared", "colocated"):
            raise FleetComposeError(E_ZDR_LORA_COLOCATION, "dedicated tenant slot required")


def _serving_config(raw, guard):
    """Check input types before the guard applies its runtime and routing rules."""
    from dataclasses import fields

    options = fields(guard.ServingConfig)
    if isinstance(raw, Mapping):
        values = {f.name: raw[f.name] for f in options if f.name in raw}
        if "runtime" not in values:
            raise FleetComposeError(guard.E_LSG_RUNTIME, "serving_cfg requires runtime")
        raw = guard.ServingConfig(**values)
    elif not isinstance(raw, guard.ServingConfig):
        # Attribute-based callers must supply the complete serving record.
        raw = guard.ServingConfig(**{f.name: getattr(raw, f.name) for f in options})

    # The guard handles both authority fields itself, with distinct refusal codes.
    for field in options:
        name = field.name
        if name in ("bind_host", "host_header"):
            continue
        value = getattr(raw, name)
        if name == "runtime":
            valid = isinstance(value, str)
        elif name == "tools":
            valid = isinstance(value, (tuple, list))
        elif name == "response_format":
            valid = value is None or isinstance(value, dict)
        else:
            # All other fields have scalar defaults. In particular, bool is not a count.
            expected = type(field.default)
            valid = isinstance(value, expected) and not (expected is int and isinstance(value, bool))
        if not valid:
            raise FleetComposeError(guard.E_LSG_RUNTIME, f"invalid serving_cfg.{name}")
    return raw


class FleetBus(ExitStack):
    """Own the lifetime of the fleet's blackboard."""


def compose_fleet(cfg=None) -> FleetBus:
    from recursion_core.fleet import arbitration, blackboard, quota_broker as quota, taint_airlock, wire_admission
    from recursion_core.routes import acp_adapter, local_serving_guard as guard

    try:
        get = _config_getter(cfg)
        serving = get("serving_cfg", {"runtime": "vllm"})
        check_zdr_lora_slot(cfg)
        check_zdr_lora_slot(serving)
        serving = _serving_config(serving, guard)
    except (AttributeError, TypeError) as exc:
        raise FleetComposeError(guard.E_LSG_RUNTIME, "invalid fleet or serving configuration") from exc
    bus = FleetBus()
    bus.guard = guard.check(serving)
    if not bus.guard.ok:
        raise FleetComposeError(bus.guard.code, bus.guard.detail)
    if get("strict_route"):
        try:
            guard.check_dual_constraint(serving.response_format, serving.tools)
        except guard.LocalServingGuardError as exc:
            raise FleetComposeError(exc.code, exc.detail) from exc

    class LockedBroker(quota.QuotaBroker):
        def register_credential(self, cred_id, kind):
            personal = self.policy == quota.PolicyLock.PERSONAL_BYO
            if (quota.CredKind(kind) == quota.CredKind.CONSUMER_CLI) != personal:
                raise FleetComposeError(E_FLEET_QUOTA_LOCK, "credential outside policy")
            super().register_credential(cred_id, kind)

        def rotate_account(self, from_cred_id, to_cred_id):
            raise FleetComposeError("E_QUOTA_ROTATION")

        failover_credential = rotate_account

    try:
        broker = LockedBroker(get("policy_lock", get("quota_policy")), state_path=get("quota_state_path"))
        if any(lock != broker.policy for lock in get("license_classes", ())):
            raise FleetComposeError(E_FLEET_QUOTA_LOCK, "mixed license classes")
        k = get("k_max", get("K_max", 1))
        if broker.policy == quota.PolicyLock.PERSONAL_BYO and (type(k) is not int or k != quota.K_MAX):
            raise FleetComposeError(E_FLEET_QUOTA_LOCK, "personal K_max must be one")
        if get("rotation") or get("rotate_account"):
            raise FleetComposeError("E_QUOTA_ROTATION")
        if get("oauth_extraction") or get("extract_oauth"):
            raise FleetComposeError("E_QUOTA_OAUTH_EXTRACTION")
        credentials = get("credentials", ())
        for cred_id, kind in credentials.items() if isinstance(credentials, dict) else credentials:
            broker.register_credential(cred_id, kind)
    except quota.QuotaBrokerError as exc:
        codes = {quota.E_QUOTA_POLICY_LOCKED: E_FLEET_QUOTA_LOCK, quota.E_QUOTA_ROTATION: "E_QUOTA_ROTATION"}
        raise FleetComposeError(codes.get(exc.code, exc.code), exc.detail) from exc
    except (TypeError, ValueError) as exc:
        raise FleetComposeError(E_FLEET_QUOTA_LOCK, "invalid quota policy or credential") from exc
    bus.quota_broker, bus.taint_airlock = broker, taint_airlock.TaintAirlock()
    bus.wire_admission = wire_admission.FleetAdmissionController(quota_broker=broker, airlock=bus.taint_airlock)
    bus.arbitration = arbitration.FairArbitrationScheduler()
    bus.acp_adapter = acp_adapter.AcpAdapter()
    try:
        path = os.fspath(get("blackboard_path", ":memory:"))
    except TypeError as exc:
        raise FleetComposeError(blackboard.E_BB_SCHEMA, "invalid blackboard_path") from exc
    bus.blackboard = bus.enter_context(blackboard.Blackboard(path, airlock=bus.taint_airlock))
    return bus
