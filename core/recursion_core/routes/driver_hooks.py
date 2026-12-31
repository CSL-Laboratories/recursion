"""Multi-CLI engine fleet registrant (seam S3: ``recursion_core.routes.driver_hooks``).

``control.hooks.compose()`` loads this module once at daemon composition and calls
``register(hooks)``. Registration opens no files, starts no threads, and reads no host state:
it only binds the engine adapter factories in ``hooks.engines`` alongside the seeded
``claude_code`` and ``codex`` adapters.

Registered fleet engines:
  * ``opencode``: ``ProfileRouteAdapter`` + ``routes.engines.opencode`` (``build_argv``,
    ``Parser``, ``CHILD_ENV``) through ``subscription_routes.guard_then_spawn`` (Q12).
  * ``pi``, ``hermes``: ``ProfileRouteAdapter`` through ``subscription_routes.guard_then_spawn``
    (Q12 Claude-subscription refusal, wrapper pin, Hermes ``auth.adopt_external_logins: false``).
  * ``cursor``, ``antigravity``: ``WrapperRouteAdapter`` (``routes.wrapper_route``) through
    ``guard_cursor_then_spawn`` / ``guard_antigravity_then_spawn``.
  * ``grok``, ``gemini_cli``: direct CLI ``RouteAdapter`` drivers backed by ``child_env.profile_for``.
  * ``devin``: ``DevinAdapter`` (``RouteAdapter``) registered via the fleet extension seam.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    from recursion_core.routes import _fleet_drivers as fleet
    from recursion_core.routes.profile_route import ProfileRouteAdapter
    from recursion_core.subscription_routes import WrapperInstall

__all__ = [
    "FLEET_ENGINES", "DIRECT_LOOP_ENGINES", "FACTORIES", "DIRECT_LOOP_FACTORIES",
    "opencode_factory", "pi_factory", "hermes_factory", "cursor_factory", "antigravity_factory", "grok_factory",
    "gemini_cli_factory", "devin_factory", "recursion_loop_factory", "register", "register_direct_loop",
    "OPENCODE_CHILD_ENV", "parse_wrapper_pin", "parse_antigravity_pin", "prepare_engine_mcp",
    "build_mcp_server_spec", "build_direct_loop_mcp_bridge", "EphemeralMcpConfig", "McpServerSpec",
    "DirectLoopMcpBridge", "McpInjectionError",
]

FLEET_ENGINES = ("opencode", "grok", "antigravity", "cursor", "gemini_cli", "pi", "hermes", "devin")
DIRECT_LOOP_ENGINES = ("recursion_loop",)

_PIN_EXPORTS = frozenset({"parse_wrapper_pin", "parse_antigravity_pin"})
_MCP_EXPORTS = frozenset({
    "prepare_engine_mcp",
    "build_mcp_server_spec",
    "build_direct_loop_mcp_bridge",
    "EphemeralMcpConfig",
    "McpServerSpec",
    "DirectLoopMcpBridge",
    "McpInjectionError",
})


def __getattr__(name: str) -> Any:
    """Resolve the module-level re-exports on first access (PEP 562) and cache them."""
    if name in _PIN_EXPORTS:
        from recursion_core.routes import _fleet_pins as pins

        value = getattr(pins, name)
    elif name in _MCP_EXPORTS:
        from recursion_core.routes import _mcp_inject as mcp_inject

        value = getattr(mcp_inject, name)
    elif name == "OPENCODE_CHILD_ENV":
        from recursion_core.routes.engines import opencode as oc

        value = oc.CHILD_ENV
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


def recursion_loop_factory(launcher, clock: Callable[[], float], credentials, environ: Mapping[str, str],
                           **options) -> Any:
    """EngineTable factory for the native ``recursion_loop`` adapter; imports the engine on first build."""
    from recursion_core.routes.engines.recursion_loop import recursion_loop_factory as build

    return build(launcher, clock, credentials, environ, **options)


def _wall(wall_clock: object) -> Callable[[], float]:
    """The wall clock a drive reads. One that cannot be called is refused here, not after the engine has started."""
    if wall_clock is None:
        return time.time
    if not callable(wall_clock):
        raise TypeError("wall_clock must be a 0-arg callable or None")
    return wall_clock


def _post_guard_env_launcher(launcher, extra_env: tuple[tuple[str, str], ...]):
    """Attach static non-secret engine flags (e.g. ``OPENCODE_DISABLE_AUTOUPDATE=1``) after guard checks pass."""
    additions = dict(extra_env)

    def wrapped(argv, *, env, **kwargs):
        merged = dict(env)
        merged.update(additions)
        return launcher(argv, env=merged, **kwargs)

    return wrapped


def _opencode_argv(binary: str | None) -> Callable[[dict], list[str]]:
    from recursion_core.routes import contract as c
    from recursion_core.routes.engines import opencode as oc

    def build(request: dict) -> list[str]:
        try:
            return oc.build_argv(request["route"]["model"], binary=binary)
        except ValueError as exc:
            raise c.RouteError(c.LAUNCH_REFUSED, f"opencode_{exc}") from None

    return build


def _profile_argv(engine: str, binary: str | None, wrapper: WrapperInstall | None) -> Callable[[dict], list[str]]:
    from recursion_core.routes import _fleet_drivers as fleet
    from recursion_core.subscription_routes import WrapperInstall

    subcmd = ("--mode", "json") if engine == "pi" else ("run", "--format", "json")

    def build(request: dict) -> list[str]:
        route = request["route"]
        model = fleet.validate_model(route["model"])
        pin = wrapper if wrapper is not None else route.get("wrapper")
        if binary is not None:
            exe = binary
        elif isinstance(pin, WrapperInstall):
            exe = pin.launcher_path
        else:
            exe = engine
        return [exe, *subcmd, "--model", model]

    return build


def opencode_factory(
    launcher,
    clock: Callable[[], float],
    credentials,
    environ: Mapping[str, str],
    *,
    binary: str | None = None,
    operator_home: str | None = None,
    wall_clock: Callable[[], float] | None = None,
) -> ProfileRouteAdapter:
    """Build the OpenCode ``ProfileRouteAdapter`` backed by ``routes.engines.opencode``."""
    from recursion_core.routes import _fleet_drivers as fleet
    from recursion_core.routes.engines import opencode as oc
    from recursion_core.routes.profile_route import ProfileRouteAdapter
    from recursion_core.routes.wrapper_route import check_operator_home

    check_operator_home(operator_home)
    checked_binary = fleet.validate_binary(binary, oc.DEFAULT_EXECUTABLE) if binary is not None else None
    wall = _wall(wall_clock)

    def driver(process, request: dict, deadline_at: float, events: list[dict]) -> dict:
        return fleet.drive_opencode(process, request, deadline_at, events, clock=clock, wall_clock=wall)

    return ProfileRouteAdapter(
        oc.ENGINE,
        _post_guard_env_launcher(launcher, oc.CHILD_ENV),
        clock,
        credentials,
        environ,
        argv=_opencode_argv(checked_binary),
        driver=driver,
        operator_home=operator_home,
        wall_clock=wall,
    )


def _make_profile_factory(engine: str):
    def factory(
        launcher,
        clock: Callable[[], float],
        credentials,
        environ: Mapping[str, str],
        *,
        binary: str | None = None,
        operator_home: str | None = None,
        wrapper=None,
        wall_clock: Callable[[], float] | None = None,
    ) -> ProfileRouteAdapter:
        from recursion_core.routes import _fleet_drivers as fleet
        from recursion_core.routes import _fleet_pins as pins

        checked_binary = fleet.validate_binary(binary, engine) if binary is not None else None
        wall = _wall(wall_clock)
        parsed_wrapper: WrapperInstall | None = None
        invalid_detail: str | None = None
        if wrapper is not None:
            try:
                parsed_wrapper = pins.parse_wrapper_pin(wrapper)
            except ValueError:
                invalid_detail = "wrapper_pin_malformed"

        def driver(process, request: dict, deadline_at: float, events: list[dict]) -> dict:
            return fleet.drive_jsonl_turn(engine, process, request, deadline_at, events,
                                          clock=clock, wall_clock=wall)

        return pins.PinnedProfileRouteAdapter(
            engine,
            launcher,
            clock,
            credentials,
            environ,
            argv=_profile_argv(engine, checked_binary, parsed_wrapper),
            driver=driver,
            operator_home=operator_home,
            wrapper=parsed_wrapper,
            wall_clock=wall,
            invalid_wrapper_detail=invalid_detail,
        )

    factory.__name__ = f"{engine}_factory"
    return factory


pi_factory = _make_profile_factory("pi")
hermes_factory = _make_profile_factory("hermes")


def _make_wrapper_factory(engine: str):
    def factory(
        launcher,
        clock: Callable[[], float],
        credentials,
        environ: Mapping[str, str],
        *,
        binary: str | None = None,
        pin=None,
        operator_home: str | None = None,
        pre_launch: Callable[[], None] | None = None,
        wall_clock: Callable[[], float] | None = None,
    ):
        from recursion_core.routes import _fleet_drivers as fleet
        from recursion_core.routes import _fleet_pins as pins
        from recursion_core.routes.wrapper_route import WrapperRouteAdapter

        checked_binary = fleet.validate_binary(binary, engine) if binary is not None else None
        wall = _wall(wall_clock)

        def driver(process, request: dict, deadline_at: float, events: list[dict]) -> dict:
            return fleet.drive_jsonl_turn(engine, process, request, deadline_at, events,
                                          clock=clock, wall_clock=wall)

        if pin is not None:
            try:
                parsed_pin = pins.parse_wrapper_pin(pin) if engine == "cursor" else pins.parse_antigravity_pin(pin)
            except ValueError:
                return pins.PinnedWrapperProxy(
                    engine,
                    launcher,
                    clock,
                    credentials,
                    environ,
                    driver=driver,
                    binary=checked_binary,
                    operator_home=operator_home,
                    pre_launch=pre_launch,
                    wall_clock=wall,
                    invalid_pin_detail="wrapper_pin_malformed",
                )
            return WrapperRouteAdapter(
                engine,
                launcher,
                clock,
                credentials,
                environ,
                argv=pins.wrapper_argv(engine, parsed_pin, checked_binary),
                driver=driver,
                pin=parsed_pin,
                operator_home=operator_home,
                pre_launch=pre_launch,
                wall_clock=wall,
            )
        return pins.PinnedWrapperProxy(
            engine,
            launcher,
            clock,
            credentials,
            environ,
            driver=driver,
            binary=checked_binary,
            operator_home=operator_home,
            pre_launch=pre_launch,
            wall_clock=wall,
        )

    factory.__name__ = f"{engine}_factory"
    return factory


cursor_factory = _make_wrapper_factory("cursor")
antigravity_factory = _make_wrapper_factory("antigravity")


def grok_factory(launcher, clock, credentials, environ, *, binary: str | None = None,
                 wall_clock: Callable[[], float] | None = None) -> fleet.GrokAdapter:
    from recursion_core.routes import _fleet_drivers as fleet

    return fleet.GrokAdapter(launcher, clock, credentials, environ, binary=binary, wall_clock=_wall(wall_clock))


def gemini_cli_factory(launcher, clock, credentials, environ, *, binary: str | None = None,
                       wall_clock: Callable[[], float] | None = None) -> fleet.GeminiCliAdapter:
    from recursion_core.routes import _fleet_drivers as fleet

    return fleet.GeminiCliAdapter(launcher, clock, credentials, environ, binary=binary, wall_clock=_wall(wall_clock))


def devin_factory(launcher, clock, credentials, environ, *, binary: str | None = None,
                  wall_clock: Callable[[], float] | None = None) -> fleet.DevinAdapter:
    from recursion_core.routes import _fleet_drivers as fleet

    return fleet.DevinAdapter(launcher, clock, credentials, environ, binary=binary, wall_clock=_wall(wall_clock))


FACTORIES = {
    "opencode": opencode_factory,
    "grok": grok_factory,
    "antigravity": antigravity_factory,
    "cursor": cursor_factory,
    "gemini_cli": gemini_cli_factory,
    "pi": pi_factory,
    "hermes": hermes_factory,
    "devin": devin_factory,
    "recursion_loop": recursion_loop_factory,
}
DIRECT_LOOP_FACTORIES = {"recursion_loop": recursion_loop_factory}


def _make_cli_fleet_factory(engine: str):
    """Construct the configured Grok Build variant without adding a fleet registration."""
    if engine != "grok_build":
        return FACTORIES[engine]
    from recursion_core.routes import _fleet_drivers as fleet

    class GrokBuildAdapter(fleet.GrokAdapter):
        engine = "grok_build"
        fallback_scrub = fleet.profile_for("grok").scrub
        fallback_key_names = (fleet.profile_for("grok").key_name,)

    def factory(launcher, clock, credentials, environ, **options):
        return GrokBuildAdapter(launcher, clock, credentials, environ, **options)
    return factory


def register_direct_loop(hooks) -> None:
    """Register the native in-process ``recursion_loop`` factory into ``hooks.engines``."""
    engines = getattr(hooks, "engines", None)
    if engines is None or not callable(getattr(engines, "register", None)):
        raise TypeError("hooks")
    for name in DIRECT_LOOP_ENGINES:
        engines.register(name, DIRECT_LOOP_FACTORIES[name])


def register(hooks, *, include_direct_loop: bool = False) -> None:
    """Register every fleet engine factory into ``hooks.engines`` (called once by ``control.hooks.compose()``)."""
    if type(include_direct_loop) is not bool:  # "false" is true: refused before anything is registered
        raise TypeError("include_direct_loop")
    engines = getattr(hooks, "engines", None)
    if engines is None or not callable(getattr(engines, "register", None)):
        raise TypeError("hooks")
    for name in FLEET_ENGINES:
        engines.register(name, FACTORIES[name])
    if include_direct_loop:
        register_direct_loop(hooks)
