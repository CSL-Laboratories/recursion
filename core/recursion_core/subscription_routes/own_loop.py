"""Own-loop subscription routes for Copilot and Nous (the owner, 2026-11-08; CSL-786, candidate).

PRODUCT.md at csl-research #1074 head 055cc7a5 (section 3.3):

* **Copilot: "Copilot's own sign-in".** The own loop reaches a Copilot subscription through GitHub's
  Copilot SDK on the user's existing ``copilot`` CLI sign-in. Recursion registers no GitHub OAuth App
  and holds no GitHub or Copilot token. The SDK's authentication order puts an explicit token,
  ``GITHUB_COPILOT_API_TOKEN``, ``COPILOT_GITHUB_TOKEN``, ``GH_TOKEN`` and ``GITHUB_TOKEN`` ahead of the
  stored ``copilot`` login, and the ``gh`` CLI's login after it. So a Copilot own-loop run passes no
  token, removes those variables (and ``COPILOT_API_URL``) from that run's child, and refuses to run when
  no stored ``copilot`` login exists rather than fall back to ``gh``.
* **Nous: "Local proxy".** The own loop reaches a Nous Portal subscription only through the user's own
  Hermes subscription proxy on their own machine, with only the ``nous`` adapter; the ``xai`` adapter
  stays off. Recursion holds no Nous token. "Their own machine only" means a loopback address; doctor
  reports the proxy address, refuses one that is not loopback, and warns when the host has other
  interactive users, since any local user can reach a loopback proxy (the proxy "accepts any bearer").

Both checks run before any spawn or request and fail closed. Nothing here reads a credential, opens a
login store, resolves a host name or touches the network: whether a stored ``copilot`` login exists is
answered by a caller-supplied probe (``has_copilot_login``), and with no probe the route refuses.

The child environment is not a copy of the parent. After the Copilot or Nous strip, only names on
``child_env``'s base allowlist remain, and a proxy value that carries userinfo or fails the proxy
rule is removed. ``spawn_copilot_own_loop`` and ``spawn_nous_own_loop`` then rebuild that mapping
with ``build_child_env`` and start the process through ``child_env.spawn``.
"""

from __future__ import annotations

import ipaddress
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

from recursion_core.child_env import build_child_env
from recursion_core.child_env.policy import (
    BASE_NAMES, VALUE_ALL_PROXY, VALUE_URLS, _ALL_PROXY_SCHEMES, _plain_text, _unsafe_proxy,
)
from recursion_core.shown_address import holds_sign_in, shown_address

from ._argv_binding import _MODEL_FLAGS, _argv_binds_model
from .validated_launch import _launch_args, _mapping_snapshot, _spawn_validated

__all__ = [
    "COPILOT_TOKEN_ENV",
    "COPILOT_STRIP_ENV",
    "NOUS_ADAPTER",
    "OwnLoopDecision",
    "OwnLoopRouteRefused",
    "check_copilot_own_loop",
    "check_nous_own_loop",
    "nous_proxy_doctor",
    "spawn_copilot_own_loop",
    "spawn_nous_own_loop",
]

# ``child_env``'s base allowlist. A name outside it never reaches a Copilot or Nous child, so a
# denylist cannot forget ``GH_PAT``, ``AWS_*`` or ``GIT_CONFIG_*``.
_CHILD_ALLOW = frozenset(BASE_NAMES)
_PROXY_VALUES = frozenset(VALUE_URLS + VALUE_ALL_PROXY)

# The Copilot SDK reads these ahead of the stored ``copilot`` login (PRODUCT.md 055cc7a5, 3.3).
COPILOT_TOKEN_ENV = ("GITHUB_COPILOT_API_TOKEN", "COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
# Removed from a Copilot own-loop child: the token variables plus the API URL override.
COPILOT_STRIP_ENV = COPILOT_TOKEN_ENV + ("COPILOT_API_URL",)
# Anything that would let the run fall back to, or be pointed at, the gh CLI login or host.
_GH_FALLBACK_ENV = ("GH_HOST", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_CONFIG_DIR")

NOUS_ADAPTER = "nous"
_NOUS_OFF_ADAPTERS = ("xai",)
_NOUS_SCHEMES = ("http", "https")

_COPILOT_FIELDS = frozenset({"engine", "auth", "method", "model"})
_NOUS_FIELDS = frozenset({"engine", "auth", "method", "base_url", "adapters", "model"})
_TOKEN_HINTS = ("token", "key", "secret", "bearer", "password", "credential", "authorization")
# Proxy settings would send a loopback-bound request to another host (proxy-aware clients honour them).
_PROXY_ENV = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "SOCKS_PROXY", "SOCKS5_PROXY"})
_MODEL_MAX = 128


def _ambient_secret(name: str) -> bool:
    """True for the parent names a Copilot or Nous child must not see, even if an allowlist grows."""

    upper = name.upper()
    if upper.startswith(("AWS_", "GIT_CONFIG")) or upper.endswith("_PAT"):
        return True
    return upper in {"GITHUB_TOKEN", "GH_TOKEN", "GH_PAT", "GITHUB_COPILOT_API_TOKEN", "COPILOT_GITHUB_TOKEN",
                     "COPILOT_API_URL"}


def _proxy_value_refused(name: str, value: object) -> bool:
    """A proxy value ``child_env`` would refuse (userinfo, a bad host, a bad scheme) does not launch."""

    if name not in _PROXY_VALUES or type(value) is not str:
        return False
    schemes = _ALL_PROXY_SCHEMES if name in VALUE_ALL_PROXY else ("http", "https")
    return _unsafe_proxy(value, schemes) is not None


def _project_child(
    engine: str, parent: Mapping[str, str], blocked: Callable[[str], bool],
) -> tuple[dict[str, str], tuple[str, ...]]:
    """The parent names that may reach the child, and the names that were removed. A name that is not text
    refuses, and so does a value that is not text under a name the child would get."""

    parent = _mapping_snapshot(parent)
    if parent is None:
        raise OwnLoopRouteRefused(engine, "parent_env_malformed")
    removed: list[str] = []
    child: dict[str, str] = {}
    for name, value in parent.items():
        if not name or "=" in name:
            raise OwnLoopRouteRefused(engine, "parent_env_malformed")
        if blocked(name) or name not in _CHILD_ALLOW or _ambient_secret(name) or _proxy_value_refused(name, value):
            removed.append(name)
        elif not _plain_text(value):
            raise OwnLoopRouteRefused(engine, "parent_env_malformed", name)
        else:
            child[name] = value
    return child, tuple(removed)


def _model(engine: str, value: object) -> str:
    """Optional model id: printable, no spaces, at most 128 characters. ``""`` when absent."""
    if value is None:
        return ""
    if type(value) is not str or not value or value.startswith("-") or len(value) > _MODEL_MAX or \
            any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise OwnLoopRouteRefused(engine, "model_malformed")
    return value


class OwnLoopRouteRefused(Exception):
    code = "own_loop_route_refused"

    def __init__(self, engine: str, cause: str, detail: str = "") -> None:
        super().__init__(f"{engine}: {cause}" + (f" ({detail})" if detail else ""))
        self.engine, self.cause, self.detail = engine, cause, detail


@dataclass(frozen=True)
class OwnLoopDecision:
    engine: str
    method: str
    child_env: Mapping[str, str]
    removed_env: tuple[str, ...] = ()
    base_url: str = ""
    adapters: tuple[str, ...] = ()
    warnings: tuple[str, ...] = field(default_factory=tuple)
    model: str = ""  # checked here; "" means the engine's default

    def __repr__(self) -> str:
        # The child's names only, never a value; the address only as shown_address builds it, with no path.
        # base_url itself keeps the address as given, the value the run works with, and is never shown.
        names = ",".join(sorted(str(k) for k in self.child_env)) if isinstance(self.child_env, Mapping) else "?"
        shown = shown_address(self.base_url, schemes=_NOUS_SCHEMES) if self.base_url else ""
        return (f"OwnLoopDecision(engine={self.engine!r}, method={self.method!r}, child_env=<{names}>, "
                f"removed_env={self.removed_env!r}, base_url={shown!r}, adapters={self.adapters!r}, "
                f"warnings={self.warnings!r}, model={self.model!r})")


def _norm(value: object) -> str:
    if type(value) is not str:
        return ""
    return "_".join(value.strip().lower().replace("-", " ").replace("_", " ").split())


def _common(engine: str, route: object, allowed: frozenset[str], method: str) -> Mapping[str, object]:
    route = _mapping_snapshot(route)
    if route is None:
        raise OwnLoopRouteRefused(engine, "route_malformed")
    held = sorted(k for k in route if any(h in k.lower() for h in _TOKEN_HINTS))
    if held:
        raise OwnLoopRouteRefused(engine, "recursion_holds_no_token", ",".join(held))
    unknown = sorted(set(route) - allowed)
    if unknown:
        raise OwnLoopRouteRefused(engine, "route_unknown_field", ",".join(unknown))
    if _norm(route.get("engine")) != engine:
        raise OwnLoopRouteRefused(engine, "engine_mismatch")
    if _norm(route.get("auth")) != "subscription":
        raise OwnLoopRouteRefused(engine, "auth_not_subscription")
    got = _norm(route.get("method"))
    if got != method:
        raise OwnLoopRouteRefused(engine, "method_not_allowed", got or "missing")
    return route


def check_copilot_own_loop(
    route: Mapping[str, object],
    parent_env: Mapping[str, str],
    *,
    has_copilot_login: Callable[[], bool] | None = None,
) -> OwnLoopDecision:
    """Decide one Copilot own-loop run. ``route``: engine="copilot", auth="subscription",
    method="copilot_cli_sign_in" (optional ``model``). Returns the child env with every token variable
    and ``COPILOT_API_URL`` removed, or raises ``OwnLoopRouteRefused``.
    """

    route = _common("copilot", route, _COPILOT_FIELDS, "copilot_cli_sign_in")
    model = _model("copilot", route.get("model"))
    strip = COPILOT_STRIP_ENV + _GH_FALLBACK_ENV
    # Any other provider credential (ANTHROPIC_API_KEY, OPENAI_API_KEY, ...) is not this run's either.
    # The allowlist then drops whatever the strip does not name (GH_PAT, AWS_*, GIT_CONFIG_*).
    child, removed = _project_child("copilot", parent_env, lambda name: name in strip or _is_provider_credential(name))
    if has_copilot_login is None:
        raise OwnLoopRouteRefused("copilot", "copilot_login_unknown", "no stored-login probe; gh fallback refused")
    try:
        present = has_copilot_login() is True
    except Exception as exc:  # a failing probe is not a login
        raise OwnLoopRouteRefused("copilot", "copilot_login_unknown", type(exc).__name__) from None
    if not present:
        raise OwnLoopRouteRefused("copilot", "no_stored_copilot_login", "run `copilot login`; gh fallback refused")
    return OwnLoopDecision("copilot", "copilot_cli_sign_in", MappingProxyType(child), removed, model=model)


_SIGN_IN_WORDS = ("credentials in proxy URL: a user name or password stands before the host; give the proxy's "
                  "address with no user name or password, since the proxy holds the sign-in")


def _parsed(text: str):
    """``text`` as the URL library reads it, or None when it does not read or its port is not a number. The
    library's error is not kept: on some interpreters its text carries the whole authority."""

    try:
        parts = urlsplit(text)
        parts.port  # noqa: B018 - raises on a bad port
    except ValueError:
        return None
    return parts


def _ip(host: str):
    """The IP address ``host`` names (an IPv4-mapped IPv6 address as its IPv4 address), or None for a name."""

    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    mapped = getattr(addr, "ipv4_mapped", None)
    return addr if mapped is None else mapped


def _loopback_url(base_url: object) -> str:
    if type(base_url) is not str or not base_url.strip():
        raise OwnLoopRouteRefused("nous", "proxy_address_missing")
    text = base_url.strip()
    # A user name or a password in the authority is looked for first, on the text as given, so such an
    # address is always refused for that. The route takes and refuses the same addresses as before: an at
    # sign in the path, the query or the fragment, or an empty user, is no sign-in. Every refusal shows the
    # address only as shown_address builds it, and none is raised while an error whose text can carry the
    # address is being handled, so no such error rides along on the refusal.
    if holds_sign_in(text):
        raise OwnLoopRouteRefused("nous", "recursion_holds_no_token", _SIGN_IN_WORDS)
    parts = _parsed(text)
    if parts is None or parts.scheme not in _NOUS_SCHEMES or not parts.hostname:
        raise OwnLoopRouteRefused("nous", "proxy_address_malformed", shown_address(text, schemes=_NOUS_SCHEMES))
    if parts.username or parts.password:  # read after the library, as before (a control character in front)
        raise OwnLoopRouteRefused("nous", "recursion_holds_no_token", _SIGN_IN_WORDS)
    addr = _ip(parts.hostname)
    if addr is None:
        # A name (even "localhost") is not resolved here; only a loopback literal is provably local.
        raise OwnLoopRouteRefused("nous", "proxy_not_loopback",
                                  f"{shown_address(text, schemes=_NOUS_SCHEMES)}: use 127.0.0.1 or ::1 as the host")
    if not addr.is_loopback:
        raise OwnLoopRouteRefused("nous", "proxy_not_loopback", shown_address(text, schemes=_NOUS_SCHEMES))
    return text


def _adapters(value: object) -> tuple[str, ...]:
    if value is None:
        return (NOUS_ADAPTER,)
    if type(value) is not tuple and type(value) is not list:
        raise OwnLoopRouteRefused("nous", "adapters_malformed")
    names = tuple(_norm(v) for v in tuple(value))
    off = sorted({n for n in names if n in _NOUS_OFF_ADAPTERS})
    if off:
        raise OwnLoopRouteRefused("nous", "adapter_must_stay_off", ",".join(off))
    if names != (NOUS_ADAPTER,):
        raise OwnLoopRouteRefused("nous", "nous_adapter_only", ",".join(names) or "empty")
    return names


HOST_USERS_UNKNOWN = ("host users unknown: interactive_users was not given, so other local users may be able "
                      "to reach the loopback proxy")
HOST_USERS_MALFORMED = ("host users unknown: interactive_users is not a list of account names, so other local users "
                        "may be able to reach the loopback proxy")


def _other_users(current_user: object, interactive_users: object) -> tuple[tuple[str, ...], bool]:
    """The other accounts' names, and whether the whole list could be read. One text is not a list of names
    (it would be read letter by letter), and an entry that is not exactly ``str`` names no account: a subclass
    can fail to hash, compare or sort. Never raises."""

    try:
        if (isinstance(interactive_users, (str, bytes, bytearray, Mapping))
                or (isinstance(interactive_users, list) and type(interactive_users) is not list)
                or (isinstance(interactive_users, tuple) and type(interactive_users) is not tuple)):
            return (), False
        users = list(interactive_users)
    except Exception:  # not iterable, or an iterator that fails part way
        return (), False
    current = current_user if type(current_user) is str else None
    names = {user for user in users if type(user) is str and user and user != current}
    return tuple(sorted(names)), all(type(user) is str for user in users)


def nous_proxy_doctor(
    base_url: object,
    *,
    current_user: str | None = None,
    interactive_users: Iterable[str] | None = None,
) -> dict:
    """Doctor line for the Hermes proxy: report the address, refuse non-loopback, warn on shared hosts.

    Never raises; returns ``{"ok", "address", "cause", "warnings"}``. ``address`` is the address checked in
    its shown form (``recursion_core.shown_address``): no sign-in; on success a plain path is shown, this
    being the one place that shows a path; on a refusal no path. "" when none was given.
    ``interactive_users`` is the
    caller's list of interactive accounts on this host; nothing is probed here. Without it the doctor
    warns that the host's users are unknown rather than reporting a clean host, and it warns the same way
    when the value is one plain text, is not iterable or holds an entry that is not text.
    """

    warnings = _shared_host_warning(current_user, interactive_users)
    try:
        url = _loopback_url(base_url)
    except OwnLoopRouteRefused as exc:
        return {"ok": False,
                "address": (shown_address(base_url, schemes=_NOUS_SCHEMES)
                            if type(base_url) is str and base_url.strip() else ""),
                "cause": exc.cause, "warnings": warnings}
    shown = shown_address(url, schemes=_NOUS_SCHEMES, plain_path=True)  # the one place that shows a path
    return {"ok": True, "address": shown, "cause": "", "warnings": warnings}


def _shared_host_warning(current_user: str | None, interactive_users: Iterable[str] | None) -> tuple[str, ...]:
    if interactive_users is None:  # "not checked" must not read as "nobody else is here"
        return (HOST_USERS_UNKNOWN,)
    others, readable = _other_users(current_user, interactive_users)
    unknown = () if readable else (HOST_USERS_MALFORMED,)
    if not others:
        return unknown
    return (f"other interactive users on this host can reach the loopback proxy: {', '.join(others)}", *unknown)


def check_nous_own_loop(
    route: Mapping[str, object],
    parent_env: Mapping[str, str],
    *,
    current_user: str | None = None,
    interactive_users: Iterable[str] | None = None,
) -> OwnLoopDecision:
    """Decide one Nous own-loop run. ``route``: engine="nous", auth="subscription",
    method="hermes_local_proxy", base_url=<loopback http(s) URL>, adapters=["nous"] (optional).
    The returned child env carries no Nous, xAI or OpenAI credential; Hermes holds the Portal sign-in.
    """

    route = _common("nous", route, _NOUS_FIELDS, "hermes_local_proxy")
    url = _loopback_url(route.get("base_url"))
    adapters = _adapters(route.get("adapters"))
    model = _model("nous", route.get("model"))
    if "/" in model:  # an adapter-prefixed id must name the nous adapter (xai/grok-3 would leave it)
        prefix = _norm(model.split("/", 1)[0])
        if prefix in _NOUS_OFF_ADAPTERS:
            raise OwnLoopRouteRefused("nous", "adapter_must_stay_off", prefix)
        if prefix != NOUS_ADAPTER:
            raise OwnLoopRouteRefused("nous", "nous_adapter_only", prefix)
    # Provider credentials, and proxy settings that would carry loopback traffic off the host.
    # The allowlist then drops whatever that strip does not name (GH_PAT, AWS_*, GIT_CONFIG_*).
    child, removed = _project_child(
        "nous", parent_env, lambda name: _is_provider_credential(name) or name.upper() in _PROXY_ENV,
    )
    return OwnLoopDecision("nous", "hermes_local_proxy", MappingProxyType(child), removed, url, adapters,
                           _shared_host_warning(current_user, interactive_users), model)


def _is_provider_credential(name: str) -> bool:
    upper = name.upper()
    if upper.startswith(("NOUS_", "XAI_", "GROK_", "HERMES_")):
        return True
    return upper.endswith(("_API_KEY", "_TOKEN", "_AUTH_TOKEN")) or upper in ("OPENAI_BASE_URL",)


def _spawn_checked(args, decision: OwnLoopDecision, home: str) -> subprocess.Popen:
    """Rebuild the checked child through ``build_child_env`` and start it. ``Popen`` is read at the call."""

    if "\0" in decision.base_url:
        raise OwnLoopRouteRefused(decision.engine, "proxy_address_malformed")
    argv, _ = args
    if decision.model:
        if not _argv_binds_model(argv, decision.model):
            raise OwnLoopRouteRefused(decision.engine, "model_malformed")
    else:
        for option in argv[1:]:
            if option == "--":
                break
            if option in _MODEL_FLAGS or option.startswith("--model="):
                raise OwnLoopRouteRefused(decision.engine, "model_malformed")
    parent = {name: value for name, value in decision.child_env.items() if name != "HOME"}
    validated = build_child_env("codex", home=home, auth_mode="subscription", parent=parent)
    return _spawn_validated(args, validated)


def spawn_copilot_own_loop(
    route: Mapping[str, object],
    parent_env: Mapping[str, str],
    argv: Sequence[str],
    *,
    home: str,
    has_copilot_login: Callable[[], bool] | None = None,
    cwd: str | Path | None = None,
) -> tuple[OwnLoopDecision, subprocess.Popen]:
    """``check_copilot_own_loop`` then ``child_env.spawn``. A refused env never reaches ``Popen``."""

    args = _launch_args(argv, cwd)
    decision = check_copilot_own_loop(route, parent_env, has_copilot_login=has_copilot_login)
    return decision, _spawn_checked(args, decision, home)


def spawn_nous_own_loop(
    route: Mapping[str, object],
    parent_env: Mapping[str, str],
    argv: Sequence[str],
    *,
    home: str,
    current_user: str | None = None,
    interactive_users: Iterable[str] | None = None,
    cwd: str | Path | None = None,
) -> tuple[OwnLoopDecision, subprocess.Popen]:
    """``check_nous_own_loop`` then ``child_env.spawn``. A refused env never reaches ``Popen``."""

    args = _launch_args(argv, cwd)
    decision = check_nous_own_loop(
        route, parent_env, current_user=current_user, interactive_users=interactive_users,
    )
    return decision, _spawn_checked(args, decision, home)
