"""Multi-CLI fleet adapter and route-loading helpers for ``daemon.control_adapter``."""

from __future__ import annotations

import math
import os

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
